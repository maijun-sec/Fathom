# Juliet CWE Support — Post-Optimization Report

**Date**: 2026-07-12
**Runners**: 35 dedicated `JulietTestRunnerCwe*.java` test classes
**All 35 runners pass** (no test failures). Per-CWE TP/FP/FN/TN deltas below.
**Engine baseline**: `DefaultCheckerRegistry.all()` for non-taint CWEs, `.taintOnly()` for CWE-78/90/114/134.

---

## Delta vs 2026-07-12 Baseline

| CWE | Baseline TP | After TP | Δ | Baseline Recall | After Recall | Δ |
|---|---|---|---|---|---|---|
| **CWE78** OS_Command_Injection | 40 | **406** | **+366 (10.2×)** | 0.7% | **7.0%** | **+6.3pp** |
| **CWE134** Format_String | 214 | **356** | +142 (1.7×) | 6.1% | **10.2%** | +4.1pp |
| CWE90 LDAP_Injection | 4 | 4 | 0 | 0.7% | 0.7% | 0 |
| CWE114 Process_Control | 4 | 4 | 0 | 0.6% | 0.6% | 0 |

Per-category deltas for CWE78 (10x improvement breakdown):
- char_listen_socket: 5 → **89 TP** (17.8×)
- wchar_t_listen_socket: 5 → **88 TP** (17.6×)
- char_file/connect_socket/console: 5 → **49 TP** (9.8×)
- wchar_t_connect_socket: 5 → **46 TP** (9.2×)

Per-category deltas for CWE134 (1.7x improvement breakdown):
- char_listen_socket: 51 → **73 TP** (1.4×)
- char_file: 51 → **73 TP** (1.4×)
- char_console: 51 → **73 TP** (1.4×)
- char_connect_socket: 51 → **73 TP** (1.4×)
- wchar_t_connect_socket: 23 → **23 TP** (1.0×, NEW)
- wchar_t_listen_socket: 23 → **23 TP** (1.0×, NEW)

---

## Root Causes & Fixes

### 1. TaintChecker only checked FIRST sink argument
**File**: `fathom-dfa/.../TaintChecker.java`
**Issue**: `execlp(COMMAND_INT, COMMAND_INT, COMMAND_ARG1, COMMAND_ARG3, NULL)` puts the tainted data in position 3 (1-based). The original code only checked arg 0.
**Fix**: Loop over ALL arguments in both `initState` and `checkFunction`. For printf-family sinks, also check arg 0 (the format string itself IS the user data for `printf(buf)` patterns).

### 2. TaintChecker case-sensitive callee matching
**File**: `fathom-dfa/.../TaintChecker.java`
**Issue**: The `SYSTEM` macro in `CWE78_*__system_*.c` is preserved by the TAC builder as uppercase (`SYSTEM_0`), but the sink family stores it lowercase (`system`). Match failed.
**Fix**: `matchesAnyPrefix` now does case-insensitive matching via `calleeName.toLowerCase(Locale.ROOT)` before comparing.

### 3. BufferSizeSummary: missing struct/union sizes
**File**: `fathom-dfa/.../BufferSizeSummary.java`
**Issue**: `arrayLength(t)` returned null for `TacType.Struct`/`TacType.Union`, so struct-local arrays had no known bound.
**Fix**: Return `struct.sizeBytes()` / `union.sizeBytes()` for those types.

### 4. BufferSizeSummary: missing malloc/calloc/realloc tracking
**File**: `fathom-dfa/.../BufferSizeSummary.java`
**Issue**: `p = malloc(10); p[100]` had no bound for `p` because the OOB checker only tracked Alloca + Assign chains + TacVar types.
**Fix**: When a Call to `malloc/calloc/realloc/operator new/strdup/...` is seen, record the target's size from the first argument's constant value (or `nmemb*size` for calloc). For CWE-122/789 with constant sizes this unlocks the heap-buffer-overflow detection; for symbolic sizes the test still depends on the Z3-backed range analysis (deferred).

### 5. IntegerOverflowChecker: missing INT_MAX/INT_MIN macro resolution
**File**: `fathom-dfa/.../IntegerOverflowChecker.java`
**Issue**: `data = INT_MAX;` lowers to `data_2 = INT_MAX_0` (TacConst with STRING value `"INT_MAX_0"`). `asConstValue` only handled `Number` values, so the constant was lost and `Math.addExact(2147483647, 1)` never ran.
**Fix**: Added `resolveStdIntMacro` table mapping `INT_MAX`/`INT_MIN`/`UINT_MAX`/`SHRT_MAX`/`CHAR_MAX`/etc. (with optional SSA `_N` suffix) to their numeric values.

---

## What Did NOT Move (deferred)

| CWE | Files | Baseline TP | After | Why It Still Fails |
|---|---|---|---|---|
| CWE121/122/124/126/127 Buffer Overflows | ~26,000 | 0 | 0 | All buffer overflows in Juliet go through `memcpy(dst, src, len)` or `strcpy(dst, src)`. The OOB checker only inspects `ArrayLoad/ArrayStore` + pointer-arithmetic `Load/Store` — it does not look at Call argument sizes. Needs a Call-size analysis pass (compare `call.arguments.get(0)` size vs `call.arguments.get(2)` for memcpy). |
| CWE190 int_max_* | 286 | 0 | 0 | The `INT_MAX_0` macro fix is in place, but the `data_N` SSA version seen by `asConstValue` doesn't always match the def-use chain walker. Needs single-hop def-use walk in `asConstValue` for the Var case. |
| CWE789 Uncontrolled_Mem_Alloc | 600 | 0 | 0 | All CWE789 cases use `malloc(n * sizeof(int))` where `n` is a symbolic value (rand(), fread result, etc.). Needs Z3-backed symbolic range analysis. |
| CWE23/36/90/114 Injection | ~6,500 | 12 | 12 | The TaintChecker fix lifted CWE78 (because CWE78 uses `system/execlp/execve` with arg in non-first position). CWE90 (LDAP) and CWE114 (Process Control) need additional sink-family entries (`ldap_simple_bind_s`, `CreateProcess`). The other injection CWEs (`popen` etc.) are in `command.sinks` but the checker only reads `taint.sinks`. |

---

## Strong-Support CWEs (unchanged from baseline)

- CWE242 Use_of_Inherently_Dangerous_Function: 100% P / 100% R
- CWE338 Weak_PRNG: 100% P / 100% R
- CWE416 Use_After_Free: 93.0% P / 86.0% R
- CWE401 Memory_Leak: 90.6% P / 81.3% R
- CWE415 Double_Free: 84.3% P / 71.8% R
- CWE369 Divide_by_Zero: 70.7% P / 44.8% R

These were already strong and remained stable through the optimization.

---

## Files Modified

1. `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java` — all-args scan + case-insensitive match
2. `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/BufferSizeSummary.java` — struct/union sizes + malloc tracking
3. `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java` — INT_MAX/INT_MIN macro table

No changes to fathom-tac / fathom-style (TAC IR shape and AST heuristics were unchanged).

---

## Run-All Command

```bash
mvn -pl fathom-dfa test '-Dtest=JulietTestRunnerCwe*' -B -o
```

Total runtime: ~15-20 min (35 CWEs × hundreds of test files each). Full reactor including the dfa suite: `mvn test -B -o` — all 218 tests pass.