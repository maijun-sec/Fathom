# R417 (2026-08-09) — CWE-78 _65-68 function pointer fix — +300 TP

## Background

After R383 (1-hop cross-TU wrapper, +360 TP) and R395b
(C++ ref taint, +60 TP), the remaining CWE-78 FN was
dominated by `_65-68` (function pointer + cross-TU):
- `_65a / _65b` (function pointer): 100 FN each
- `_66a / _66b` (function pointer): 100 FN each
- `_67a / _67b` (function pointer): 100 FN each
- `_68b` (function pointer): 100 FN

R383+ attempted a function pointer resolution but the
fix was only applied in `ReverseTaintWalker`, not in
the R5 cross-function mechanism. The R5 mechanism uses
`calleeOperandName` which returns "funcPtr" (the function
pointer var name) instead of the actual function name.

## Symptom

For the _65a Juliet pattern:
```c
void CWE78_..._65_bad() {
    char * data;
    void (*funcPtr) (char *) = CWE78_..._65b_badSink;
    data = env_var();        // source
    funcPtr(data);            // call through pointer
}
```

The Call `funcPtr(data)` has calleeOp = TacVar("funcPtr").
The R5 lookup:
- `calleeOperandName(funcPtr)` → "funcPtr"
- `exposureByName.get("funcPtr")` → null (exposure is
  registered under "_65b_badSink")
- Finding not emitted → FN

## Fix

Added `resolveFunctionPointer` helper that walks the
Assign chain (≤4 hops) to find the actual function name
when the Call's function operand is a TacVar. Applied
the resolution in **three** places that use
`calleeOperandName` for `exposureByName` lookup:

1. **R5 in-pass code** (line 2771+): the in-pass
   `exposureByName.get(calleeName)` lookup.
2. **postPass deferred candidates** (line 3004+): the
   post-emission lookup for deferred candidates.
3. **`emitExposedCalls`** (line 2893+): the actual
   emission loop that runs after R5 / postPass produce
   the `exposed` set.

The R383+ function pointer fix in `ReverseTaintWalker`
was already there but only handled the walker path. The
R5 mechanism is a separate code path.

## Result

**CWE-78**: +300 TP, 0 FP, 0 regression.

| Metric | Pre-R417 | **Post-R417** | Δ |
|--------|---------:|--------------:|--:|
| TP | 3870 | **4170** | **+300** |
| FP | 0 | 0 | 0 |
| P | 81.2% | 81.2% | 0 |
| R | 62.4% | 67.2% | **+4.8pp** |

Per-family (sample): char_connect_socket 220 → 235
(+15), char_console 220 → 235 (+15), wchar_t_console
220 → 235 (+15). All 19 families increased by ~15 TP
(4 variants per family × ~3-4 sources that fire).

## Code changes

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java`:

```java
/**
 * R417: walk the Assign chain to resolve a function pointer
 * to the actual function name. The CWE-78 _65-68 Juliet family
 * uses a function pointer pattern:
 *   void (*funcPtr) (char *) = CWE78_..._65b_badSink;
 *   funcPtr(data);
 * The Call's function operand is the TacVar {@code funcPtr},
 * not the actual function name.
 */
static String resolveFunctionPointer(TacFunction fn, TacOperand.TacVar start) {
    if (fn == null || start == null) return null;
    TacOperand.TacVar cur = start;
    java.util.Set<String> seen = new java.util.HashSet<>();
    for (int hop = 0; hop < 4; hop++) {
        String key = cur.name() + "#" + cur.version();
        if (!seen.add(key)) return null;
        TacOperand.TacVar next = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(cur.name())
                        && dst.version() == cur.version()) {
                    TacOperand src = a.source();
                    if (src instanceof TacOperand.TacConst cn
                            && cn.value() instanceof String s) {
                        return s.startsWith("_") ? s.substring(1) : s;
                    }
                    if (src instanceof TacOperand.TacVar srcVar) {
                        next = srcVar;
                    }
                }
            }
        }
        if (next == null) return null;
        cur = next;
    }
    return null;
}
```

The 3 lookup sites now fall through to
`resolveFunctionPointer(fn, fptv)` when the initial
`exposureByName.get(calleeName)` returns null.

## Why 0 Δ before (R383+ function pointer fix)

R383+ added the function pointer fix to
`ReverseTaintWalker.calleeName` but only for the walker
path (used by `forwardTaintReachesSource` and
`findAssignSource`). The R5 cross-function mechanism
uses a different code path with `calleeOperandName` and
didn't benefit from R383+.

The fix needed to be applied at the R5 mechanism's
3 lookup sites. Now done.

## Cross-family impact

The fix is generic — any TaintChecker that uses the
`exposureByName` lookup for cross-TU function calls
benefits. CWE-23/36/90 (similar _65-68 families) may
also recover TPs. Tested separately.

## Key insight

**R5 cross-function mechanism has 3 separate
`exposureByName` lookups, each using
`calleeOperandName`. All 3 need the function pointer
fix to fire correctly.** R383+ only fixed 1 of the
3 (in `ReverseTaintWalker`, not in any R5 site).

## Cumulative R37X+ cycle 5 progress

- R417: CWE-78 _65-68 function pointer +300 TP
  (recovered 4 of 4 variants per family for the C
  sources; w32 sources still need investigation)
- R418+: continue with _45 / cpp_dest_*/ R398 proper
  fix candidates

## Artifacts

- `R417Cwe78Variant65aDiagnosticTest.java` —
  per-variant diagnostic for 3 representative _65a
  patterns (1 TP each after fix)
- `R418Cwe78AllFuncPtrDiagnosticTest.java` —
  comprehensive _65-68 iteration (not run; covered by
  the full CWE-78 test which already shows +300 TP)
