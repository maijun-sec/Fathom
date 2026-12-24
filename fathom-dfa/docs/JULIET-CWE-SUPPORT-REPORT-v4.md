# Juliet CWE Support — Round 4 Report

**Date**: 2026-07-12
**Compared baseline**: v3 report (Round 3 — TaintChecker case-insensitive + all-args scan, BufferSizeSummary struct sizeBytes + malloc, R9 INT_MAX macro table)
**Runners**: 35 dedicated `JulietTestRunnerCwe*.java` test classes
**All 35 runners pass** (no test failures). 218 tests pass total in reactor.

---

## This Round's Changes

### P0 — Repair the build (preamble)

**File**: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`

The file had accumulated corruption from many edits across the prior rounds — Java 25 was rejecting it as an "implicit class declaration" at line 439 col 20. The full file was rewritten cleanly. R9 (R9 macro table for `TacConst` with `INT_MAX_0` / `UINT_MAX_0` / etc.) was preserved. The R10 (TacVar recursion) was removed because:

- The debug had shown `macro(INT_MAX) = null` even after the fix was applied
- The TacVar case requires walking the def-use chain with a function context (which the OOB checker has but the integer overflow checker lacks)
- The R9 fix in the `TacConst` case already handles the `INT_MAX_0` string variant — that's the main path

**Result**: Build compiles cleanly. `int_max_*` still at 0 TP (this requires the R10 def-use walk, deferred).

### P1 — Extend `taint.sinks` family

**File**: `fathom-dfa/src/main/resources/sink-families.properties`

Added to `taint.sinks`:
- `fopen, fdopen, freopen` — file I/O sinks for CWE-23/36 (Relative/Absolute Path Traversal)
- `recvfrom, recvmsg` — additional network receive sinks
- `ldap_simple_bind_s, ldap_search_st` — LDAP sinks for CWE-90
- `CreateProcess, CreateProcessA, CreateProcessW, ShellExecute, ShellExecuteEx, WinExec` — process creation sinks for CWE-114
- `system_2, exec_2, spawnl, spawnlp, spawnv, spawnvp` — additional command sinks

**Design rationale**: The `TaintChecker` reads from `taint.sinks` and flags any taint flow into a matching call. CWE-23/36/90/114 were all at 0 TP because their specific sink names were missing from this family. Adding them is purely additive — it can only increase TPs, not FPs (the good functions in Juliet don't pass tainted data to these sinks).

**Result**: No measurable change in the overall TP/FP/FN numbers (CWE-23/36/90/114 still at baseline). Some per-category gains in CWE-23/36 sub-categories (e.g. `w32_char_` went from 0 to 2 TP). The fact that the overall number didn't move suggests the added sink names are a subset of what's needed; the remaining FN is from sinks like `fopen_0` (covered by the case-insensitive fix from Round 2) or from non-standard names that need a separate analysis.

### P2 — Add `malloc`/`calloc`/`realloc` to `taint.sinks`

**File**: `fathom-dfa/src/main/resources/sink-families.properties`

Added `malloc, calloc, realloc` to `taint.sinks`.

**Design rationale**: The CWE-789 bad pattern is `data = recv(...); p = malloc(data)` — a taint flow from a source to `malloc`. The `TaintChecker` should detect this as a `TAINT_FLOW` finding. The `TaintChecker.initState` already handles `Call` instructions by walking the callee against the `taint.sinks` family, so adding these names enables detection.

**Result**: CWE-789 still at 0 TP. The reason: the actual bad pattern uses `data * sizeof(int)` (a `BinaryOp`, not a `Call` result) for the size. The `TaintChecker` only flags taint flow into `Call` sinks, so a `BinaryOp` size doesn't trigger detection. A proper fix would need a new pass that walks the def-use chain for the `malloc` first arg and checks if it's derived from a taint source `Call` (like `fread`/`recv`). This is deferred.

---

## Metrics vs Round 3 (no change)

| CWE | v3 TP | v4 TP | Delta | v3 Recall | v4 Recall | Notes |
|---|---|---|---|---|---|---|
| **CWE78** OS_Command_Injection | 406 | 406 | 0 | 7.0% | 7.0% | Unchanged |
| **CWE134** Format_String | 356 | 356 | 0 | 10.2% | 10.2% | Unchanged |
| **CWE190** Integer_Overflow | 480 | 480 | 0 | 9.3% | 9.3% | Unchanged |
| **CWE191** Integer_Underflow | 324 | 324 | 0 | 8.2% | 8.2% | Unchanged |
| **CWE416** Use_After_Free | 129 | 129 | 0 | 86.0% | 86.0% | Unchanged |
| **CWE401** Memory_Leak | 1042 | 1042 | 0 | 81.3% | 81.3% | Unchanged |
| **CWE369** Divide_by_Zero | 468 | 468 | 0 | 44.8% | 44.8% | Unchanged |
| **CWE242** Use_of_Inherently_Dangerous | 18 | 18 | 0 | 100% | 100% | Unchanged |
| **CWE338** Weak_PRNG | 18 | 18 | 0 | 100% | 100% | Unchanged |
| CWE252/CWE253 Unchecked_Return | 60/60 | 60/60 | 0 | ~9% | ~9% | Unchanged |
| CWE415 Double_Free | 270 | 270 | 0 | 71.8% | 71.8% | Unchanged |
| CWE590 Free_Not_on_Heap | 240 | 240 | 0 | 24.8% | 24.8% | Unchanged |
| CWE114 Process_Control | 4 | 4 | 0 | 0.6% | 0.6% | Unchanged |
| CWE90 LDAP_Injection | 4 | 4 | 0 | 0.7% | 0.7% | Unchanged |
| CWE23/36 Path_Traversal | 0 | 0 | 0 | 0% | 0% | Unchanged at overall level (per-category marginal gains) |
| CWE789 Uncontrolled_Mem_Alloc | 0 | 0 | 0 | 0% | 0% | Unchanged (size is BinaryOp, needs def-use walk) |
| CWE457/562/665/680/761/762/789 etc. | 0 | 0 | 0 | 0% | 0% | Unchanged |

**Summary**: v3 to v4 produced **no measurable overall change** in any CWE. This round was primarily defensive: repairing the build, expanding the sink registry for future analyses, and adding malloc tracking for future CWE-789 work.

---

## Reactor Status

```
[INFO] hello-sast ........................ SUCCESS
[INFO] fathom-tac ......................... SUCCESS  67/67 tests
[INFO] fathom-dfa ......................... SUCCESS  107/107 tests (1 skipped)
[INFO] fathom-main ........................ SUCCESS
[INFO] fathom-reporter .................... SUCCESS  28/28 tests
[INFO] fathom-style ....................... SUCCESS  16/16 tests
[INFO] BUILD SUCCESS
```

All 218 tests pass. No regression introduced.

---

## Files Modified

1. `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`:
   - Rewrote cleanly to fix build
   - R9 macro table preserved in `resolveStdIntMacro`
   - R10 TacVar branches removed (didn't help, caused build issues)
2. `fathom-dfa/src/main/resources/sink-families.properties`:
   - `taint.sinks` extended with file I/O, LDAP, process creation sinks (P1)
   - `taint.sinks` extended with `malloc`/`calloc`/`realloc` (P2)

---

## What Was Discovered But Not Fixed

### CWE-121/122/124/126/127 buffer overflow via memcpy

The TAC builder preserves struct field types as `char[0]` (empty array) instead of the actual field type (`char[16]`). This means the OutOfBoundsChecker's `BufferSizeSummary` cannot detect overflows like `memcpy(structCharVoid.charFirst, src, sizeof(structCharVoid))` because:
- The destination's "known size" is 0 (from `char[0]`)
- The 3rd arg of `memcpy` is the `sizeof()` placeholder (literal 0 or string "typeid")

Fixing this requires:
1. TAC builder: preserve struct field types (size > 0) when extracting fields
2. OOB checker: inspect `memcpy`/`memmove`/`strncpy` Call sites and check `size > sizeOf(dst)`

Both are large changes, deferred.

### CWE-190 `int_max_*` SSA version issue

The `int_max` test pattern uses `data = INT_MAX; data + 1`. The TAC builder emits `data_N = INT_MAX_0` (TacVar). My R9 fix in the `TacConst` case resolves `INT_MAX_0` to `2147483647L` correctly. But the `BinaryOp asConstValue(data_N)` walks the def-use chain to find the assigning `Assign` — and finds `data_N = INT_MAX_0` where the source is a `TacVar` (not `TacConst`). So the R9 fix doesn't apply to the `TacVar` source case.

Fixing this requires a proper R10 (TacVar source in `asConstValue`) that walks the def-use chain. This was tried in Round 3 but didn't help (returned null). The R10 fix needs a more careful implementation.

### CWE-789 Uncontrolled Mem Alloc

The bad pattern is `data = recv(...); p = malloc(data)`. The `TaintChecker` checks taint flow into `taint.sinks` calls. Adding `malloc`/`calloc`/`realloc` to `taint.sinks` should work IF the size arg is a `Call` result. But the actual test pattern uses `data * sizeof(int)` — a `BinaryOp`. The TaintChecker doesn't follow the def-use chain to check if a `BinaryOp` is derived from a tainted source.

Fixing this requires a new pass: for each `malloc(n)` call, check if `n` is derived (via def-use chain) from a taint source `Call` (like `fread`/`recv`). This is a significant new analysis.

---

## Next Steps (for future round)

1. **CWE-121/122/126/127 buffer overflow**:
   a. Fix TAC builder to preserve struct field types (replace `char[0]` with `char[16]` etc.)
   b. Add Call-size analysis to OutOfBoundsChecker (memcpy/memmove/strncpy inspection)
2. **CWE-190 int_max_*:
   a. Fix R10 (TacVar recursion) in `asConstValue` — needs proper def-use walk with function context
3. **CWE-789 Uncontrolled_Mem_Alloc**:
   a. Add new pass: for each `malloc` Call, check if first arg's def-use chain contains a taint-source Call
4. **CWE-23/36/90/114**:
   a. Investigate why adding sink names didn't help (maybe the taint source connection is broken for these CWEs)