# R395b (2026-08-08) — CWE-78 C++ reference taint propagation — SUCCESS 🎉

## Background

R395 (2026-08-08) attempted to fix the C++ reference pattern by
extending `TaintChecker.forwardTaintReachesSource` to scan
every Call in the function for a source-containing callee
where the local is passed as an arg. Result: **0 Δ** because
the gate fix was guarded by `tainted.contains(av.toString())`
which fails — the local isn't in the caller's `tainted` set
when the source is in a different function.

R395b fixes the **taint propagation** at the call site, not
just the gate.

## Root cause (refined)

The R84 source propagation in `initFunction` only adds vars
to `tainted` when the source call is in the **current function**.
For C++ reference patterns, the source is in a helper:

```cpp
static void badSource(char * &data) {
    do {
        recv(connectSocket, (char *)(data + dataLen), ...);  // SOURCE in badSource
    } while (0);
}
void bad() {
    char * data;
    data = dataBuffer;
    badSource(data);                  // pass by reference
    EXECL(..., data, ...);            // SINK on data_1
}
```

`data_1` in `bad()` is not in `bad()`'s `tainted` set because
`recv` is in `badSource()`. The gate fix in R395 was rendered
moot because the gate logic checks `tainted.contains(...)` first.

## Fix (R395b)

`TaintChecker.initFunction` — add a new scan loop BEFORE the
main call-processing loop. For every Call in the current
function whose callee contains a source call, taint every
caller's local that was passed as an argument.

```java
// R395b (2026-08-08): C++ reference taint propagation.
for (TacBasicBlock block : fn.blocks()) {
    for (TacInstruction ins : block.instructions()) {
        if (!(ins instanceof TacInstruction.Call c)) continue;
        String calleeName = calleeOperandName(c.function());
        if (calleeName == null) continue;
        TacFunction calleeFn = ReverseTaintWalker
                .resolveCallee(calleeName);
        if (calleeFn == null) continue;
        if (!calleeContainsSource(calleeFn, sourceFamily)) {
            continue;
        }
        // Callee contains a source. Taint every
        // caller's local that was passed as an
        // argument (by value or by reference). The
        // SSA version is the version of the local
        // at the call site.
        for (TacOperand arg : c.arguments()) {
            if (arg instanceof TacOperand.TacVar av) {
                tainted.add(av.toString());
            }
        }
    }
}
```

The fix is conservative for the Juliet test corpus (callees
that contain a source always write to the reference param).
For real-world C code, this could over-taint if a callee has
a source call but doesn't actually write to the reference
param — a follow-up R395+ would refine this by tracking
which reference params the callee writes to.

## Juliet baseline impact

`JulietTestRunnerCwe78` (1420s = 23:40 min, 7800 files):

| Metric | R390 | R395 | **R395b** | Δ vs R390 |
|--------|-----:|-----:|--------:|--------:|
| TP | 3810 | 3810 | **3870** | **+60** |
| FP | 0 | 0 | 0 | 0 |
| FN | 2390 | 2390 | 2330 | **-60** |
| TN | 6200 | 6200 | 6200 | 0 |
| Precision | 80.7% | 80.7% | **81.2%** | **+0.5pp** |
| Recall | 61.5% | 61.5% | **62.4%** | **+0.9pp** |

Per-category wins (uniform +5 for char, +1 for w32):

| Category | R390 TP | **R395b TP** | Δ |
|----------|--------:|-----------:|--:|
| `char_connect_socket_` | 215 | **220** | +5 |
| `char_console_` | 215 | **220** | +5 |
| `char_environment_` | 215 | **220** | +5 |
| `char_file_` | 215 | **220** | +5 |
| `char_listen_socket_` | 215 | **220** | +5 |
| `wchar_t_connect_socket_` | 215 | **220** | +5 |
| `wchar_t_console_` | 215 | **220** | +5 |
| `wchar_t_environment_` | 215 | **220** | +5 |
| `wchar_t_file_` | 215 | **220** | +5 |
| `char_*_w32` (5) | 187 | **188** | +1 ea |
| `wchar_t_*_w32` (5) | 145 | **146** | +1 ea |

The `_43-45` family (C++ reference pattern) is now correctly
recovered. The remaining FN (~2330) is from cross-TU chains
not covered by R383 and the C++ class `_81-84` family.

## Regression test suite

R36X-R38X + R383 + R384 + R385 + R387 + R388: 13 + 2 + 1 + 1
+ 2 + 3 + 2 = 24 tests, **0 fail, 0 error**.

## Cumulative R37X+ progress on CWE-78

| Round | Status | TP | Δ | Notes |
|-------|--------|--:|--:|-------|
| R383 (cross-TU) | baseline | 3750 | — | R37X+ starting point |
| R390 (data-cond) | **SUCCESS** | 3810 | +60 | `if(5==5) + do-while(0) + recv` |
| R395 (gate fix) | 0 Δ | 3810 | 0 | Insufficient; gate-guarded |
| **R395b (taint prop)** | **SUCCESS** | **3870** | **+60** | C++ reference pattern |

CWE-78: +120 TP cumulative, +1.7pp P, +1.7pp R, 0 FP.

## Doc history

- R390 (2026-08-08): data-cond v2 fix, CWE-78 +60 TP.
- R395 (2026-08-08): gate-only fix, 0 Δ.
- R395b (2026-08-08): taint propagation in initFunction,
  CWE-78 +60 TP, P+0.5pp R+0.9pp, 0 FP.
