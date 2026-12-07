# R395 (2026-08-08) — CWE-78 C++ reference pattern — 0 Δ (FINDINGS)

## Background

R390 (2026-08-08) fixed the CWE-78 data-cond `if(5==5) + do-while(0) +
recv` pattern (+60 TP). The remaining CWE-78 FN (~95/300 per
category) is dominated by:

- **C++ reference pattern** (`_43-45` family):
  ```cpp
  static void badSource(char * &data) {
      do {
          recv(connectSocket, (char *)(data + dataLen), ...);  // SOURCE
      } while (0);
  }
  void bad() {
      char * data;
      data = dataBuffer;
      badSource(data);                  // pass by reference
      EXECL(..., data, ...);            // SINK on the same local
  }
  ```

- **Cross-TU remaining** (some `_63-68` not in R383 scope)
- **C++ class** (`_81-84` family)

## R395 attempt

R395 extended `TaintChecker.forwardTaintReachesSource` to also
recognise the C++ reference pattern: when the sink arg is a local
passed (by value or by reference) to a callee containing a source
call, the gate should pass.

`TaintChecker.java` ~line 3959 — new scan loop after the existing
`Call with target == cur` check.

## Result: 0 Δ

`JulietTestRunnerCwe78` (1183s = 19:43 min):

| Metric | R390 | **R395** | Δ |
|--------|-----:|--------:|--:|
| TP | 3810 | **3810** | 0 |
| FP | 0 | 0 | 0 |
| FN | 2390 | 2390 | 0 |
| Precision | 80.7% | 80.7% | 0 |
| Recall | 61.5% | 61.5% | 0 |

The per-category numbers are identical to R390.

## Why 0 Δ

The R395 fix in `forwardTaintReachesSource` is **gated** by:

```java
if (tainted != null
        && tainted.contains(av.toString())     // <-- gate
        && forwardTaintReachesSource(...)) {
    return true;
}
```

The C++ reference pattern's `data_1` is **not** in `bad()`'s
`taintedByFunction` set, because:

- The R84 source propagation in `initFunction` only adds vars
  tainted by source calls **in the current function**.
- The source (`recv`) is in `badSource()`, not in `bad()`.
- The cross-function taint propagation that would carry taint
  from `badSource`'s return value to `data_1` doesn't apply
  (C++ reference writes through a pointer, not via a return).

The pre-R395 gate-fall-through path is only entered when
`tainted.contains(av.toString())` is true, which is the R383
cross-TU pattern (`data = badSource()` where `badSource` returns
tainted). For C++ reference, this pre-condition fails.

## What R395+ would need

The actual fix is in `TaintChecker.initFunction` / R84 source
propagation: when a Call's argument is a local AND the callee
contains a source call, add the caller's local to `tainted`
**after** the call. The C++ reference semantics make this safe
— the callee writes through the reference, so the local is
definitely tainted after the call.

This is a 1-2 round fix:
- **R395b**: in `initFunction`, scan every Call. For each Call
  whose callee has a source call, add the caller's local args
  to `taintedByFunction` for the caller.
- **R396**: extend R395b to also propagate taint to the caller's
  local when the callee WRITES to a `&` reference param (not
  just returns).

Each is non-trivial. R395b alone would close the C++ reference
gap (+30-60 TP on CWE-78).

## Doc history

- R390 (2026-08-08): data-cond `if(5==5) + do-while(0) + recv`,
  CWE-78 +60 TP.
- R395 (2026-08-08): C++ reference pattern gate-fall-through,
  0 Δ. Fix is in initFunction taint propagation, deferred.
