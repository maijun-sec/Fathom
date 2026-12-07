# R438 (2026-08-09) — CWE-122 cpp_dest_* dest-size tracking — FINDINGS ONLY (TacBuilder issue)

**Date**: 2026-08-09
**Cycle**: 10 (R438)
**Status**: FINDINGS ONLY — TacBuilder loses new[] size argument
**Builds on**: R405 (CWE-122 s05 baseline: cpp_dest_char_ 0 TP, cpp_dest_wchar_t_ 0 TP)

## R405 finding (recap)

CWE-122 s05 baseline per-family:
- `cpp_dest_char_`: TP=0, FP=0, FN=64, TN=64 (0 recall)
- `cpp_dest_wchar_t_`: TP=0, FP=0, FN=64, TN=64 (0 recall)
- `cpp_src_char_`: TP=54, FP=12, FN=10, TN=52 (84% recall)
- `cpp_src_wchar_t_`: TP=54, FP=12, FN=10, TN=52 (84% recall)

The `cpp_dest_*` family has 0 TP / 0 FP — every BAD case
missed AND every GOOD case suppressed. The engine has no
information about the destination buffer's size.

## R438 investigation

Created `R438Cwe122CppDestCharIrDumpTest` to dump the IR for
`CWE122_Heap_Based_Buffer_Overflow__cpp_dest_char_cat_01.cpp`.

### BAD function IR

```tac
[3] nop
[4] alloc_0 = new char()    // <-- source: data = new char[50]
[5] data_2 = alloc_0
[6] nop
[7] gep_0 = gep data_2, 0]
[8] *(gep_0) = ' '
[9] nop
[10] source_0 = alloca char[100], source
[11] call_0 = memset_0(source_0, 'C', 99)
[12] nop
[13] gep_1 = gep source_0, 99]
[14] *(gep_1) = ' '
[15] nop
[16] call_1 = strcat_0(data_2, source_0)  // sink
```

### GOOD function IR

```tac
[3] nop
[4] alloc_0 = new char()    // <-- source: data = new char[100]
[5] data_2 = alloc_0
...
[16] call_1 = strcat_0(data_2, source_0)  // sink
```

## Critical finding: TacBuilder loses `new[]` size

**The C++ source `data = new char[50]` is lowered to
`alloc_0 = new char()` in the IR.** The size argument `[50]`
(and `[100]` for the GOOD case) is **silently dropped** by the
TacBuilder when emitting the `new char[]` (a.k.a. `operator
new[]`) Call.

The resulting IR has:
- `new char()` for both BAD (50 bytes) and GOOD (100 bytes) —
  identical
- `alloc_0` of type `char*` (pointer to char), not `char[50]`
  or `char[100]` (array types)

**The size information is gone by the time the dataflow
analyses run.** No amount of post-IR analysis can recover the
size because the size was never in the IR to begin with.

## Comparison with `cpp_src_*` (84% recall)

The `cpp_src_*` family has 84% recall because the SOURCE is
`new char[]` AND the SINK is strcat/strcpy. The dataflow can
track `data_2` (the dest of the new) to the strcat call and
report the overflow. The size 50/100 isn't needed for the
source family because the OOB is detected by the taint /
allocation tracking, not by size comparison.

For the `cpp_dest_*` family, the overflow is at the strcat
SINK: `strcat(data, source)` where `data` is the new[] buffer
(50/100) and `source` is 100. The OOB happens when
`sizeof(data) < strlen(data) + strlen(source) + 1`. This
requires knowing `sizeof(data)` (the dest size).

Without the dest size, the engine can only report
"tainted data to strcat" (which it might do), but cannot
distinguish the BAD case (50 bytes, source 100 → overflow)
from the GOOD case (100 bytes, source 100 → no overflow).

## Why this is multi-round

The fix is in the **TacBuilder** (`fathom-tac`), not the
`fathom-dfa` dataflow analysis. The `translateNew` or
`translateCxxNewExpr` method in TacBuilder needs to:
1. Recognize `new T[N]` as a sized array allocation (vs
   `new T` which is a single-object allocation)
2. Emit the Call with TWO arguments: the size N and the
   type T (or the array length as a separate constant)
3. Or, encode the size in the Call's return type
   (`char[50]` instead of `char*`)

The BufferSizeSummary's `isAllocatorCallee` already recognizes
`operator new` and `operator new[]` and reads the first arg as
the size. If TacBuilder emitted the size as the first arg
(e.g. `operator new[] (50, ...)`), the existing tracking would
just work.

A proper fix requires:
1. TacBuilder change to preserve `new T[N]` size
2. Test that existing CWE-122 / CWE-789 baselines don't
   regress
3. Test that the new `cpp_dest_*` family fires correctly
4. Possibly new test for the GOOD case to ensure no FP

## Alternative: estimate size from `delete[]` count

For a 1-round workaround (not a real fix), the engine could
try to infer the size from a subsequent `delete[] data` call
or from the type's array-ness. But this is unreliable and
risky.

## Cumulative state

CWE-122 R432 → R438:
- TP: 211 → 211 (0 Δ)
- 0 regression
- 0 fix applied

## Artifacts

- `R438Cwe122CppDestCharIrDumpTest.java` — IR dump showing
  `new char[50]` lowered to `new char()` (size dropped)
- Confirmed: TacBuilder loses `new[]` size; dest-size
  tracking is impossible at the dataflow level
- Recommended: dedicated TacBuilder round to preserve
  `new T[N]` size in the IR
