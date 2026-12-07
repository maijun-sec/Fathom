# R362: OutOfBounds wchar_t_type_overrun fix attempts (2026-08-06) — FAILED & PARTIAL

## Outcome

R362 attempted two fixes for the CWE-121/CWE-122
`wchar_t_type_overrun_` 36-FP-per-CWE bucket and **neither
fix changed the metric** after a full CWE-121 Juliet run.
The R362 v1 (OobReverseValidate 3-regex shape split) is
preserved as a future-proofing change but does not by itself
drop the targeted findings. The R362 v2 (byte-bound in
sourceName emission) is reverted because it didn't move the
metric either. Both Juliet CWE-121 runs returned
`TP=3054 FP=2335` (pre-R362) and `wchar_t_type_overrun_`
stayed at `TP=36 FP=36 FN=0 TN=0`.

## Why neither fix worked

The CWE-121 `wchar_t_type_overrun_memmove_01.c` `BadSink`
is

```c
typedef struct _charVoid {
    wchar_t charFirst[16];   // 64 bytes
    void * voidSecond;
    void * voidThird;
} charVoid;

/* BadSink: writes 16*4+8+8 = 80 bytes into charFirst[16] */
memmove(structCharVoid.charFirst, SRC_STR, sizeof(structCharVoid));
```

`OutOfBoundsChecker.checkCallSize` walks the IR:

1. `dstVar` = the TacVar holding the result of
   `&structCharVoid.charFirst` (a GEP of the struct).
2. `summary.sizeOf(dstVar)` → `sizeOfInternal` returns
   `UNKNOWN_BOUND` because the GEP's `v.type()` is
   `Pointer-to-wchar_t` and `arrayLength(Pointer)` is
   `null`.
3. The R49 pointer-chain fallback runs: `info.base` is
   `structCharVoid` (the whole struct), `info.totalOffset
   = 0` (no offset, the GEP just projects the first
   field). `summary.sizeOf(info.base)` returns
   `structCharVoid.sizeBytes() = 32` (16 + 8 + 8 on
   Linux). So `bound = 32` — the whole struct, not
   the 16-element / 64-byte `charFirst` field.

The check `concreteSize (80) > bound (32)` fires, the
sourceName becomes `memmove-size=80 bound=32`, and the
R200 reverse-validate with `N < M` (`80 < 32`) returns
`false` → path is preserved. BadSink = TP, correct.

For the `GoodSink` (`memmove(... , sizeof(structCharVoid.charFirst))`,
size = 64), the same path runs: `concreteSize (64) >
bound (32)` true, sourceName `memmove-size=64 bound=32`,
R200 `64 < 32` false → preserved. GoodSink = FP, the
bug.

**The actual `bound` for the `charFirst` field is 64
bytes, not 32**. The R49 pointer-chain resolution is
designed for `data = dataBuffer - 8` patterns, not for
struct-field projection GEPs. The R49 fallback returns
the *struct's* total size, not the *projected field's*
size.

## What R362 v1 did (preserved)

`OobReverseValidate` was split from a single regex
`(?:const|index|offset|size|strlen)(?:<=|<|=)(\d+).*?(?:base-size|bound)=(\d+)`
into three shape-specific patterns:

- `OOB_CONST_BOUND_RE` (element-index) — `N < M`
- `OOB_SIZE_BOUND_RE` (memcpy byte-size) — `N <= M`
- `OOB_STRLEN_BOUND_RE` (strcpy char-count) — `N < M`

This is correct in principle: a memcpy with `size=N
bound=M` and `N == M` is byte-exact and in-bounds; a
strcpy with `strlen=N bound=M` and `N == M` overflows by
the NUL byte. R362 v1 ships the unit test
`R362OobReverseValidateSizeEqBoundTest` (9 cases) and
passes 786/787 unit tests (1 pre-existing Z3 skip). It
is the correct shape for the reverse-validate logic.

What it does **not** do is fix the actual emission —
the sourceName emitted at `OutOfBoundsChecker.
checkCallSize` line 868 is still `bound=32` (the wrong
struct-total number from R49), not `bound=64` (the
correct field size). The reverse-validate sees
`size=64 bound=32` and correctly says "32 is not
in-bounds for 64". The fix has to be at the emission
site, not the validation site.

## What R362 v2 did (reverted)

R362 v2 introduced a `boundBytes` variable in
`OutOfBoundsChecker.checkCallSize` line 732-756, set
to `bound * pointee.sizeBytes()` when the pointee is
known. The forward fire threshold
(`concreteSize > bound`) kept the element-count `bound`
(preserving the pre-R361 behaviour for the
symbolic-index `data[i]` path, which R361 v1 had broken).
The sourceName emission at line 833 (strcpy) and line
868 (memcpy/memmove/strncpy) used `boundBytes`.

R362 v2 didn't change the metric either. Reason: in
the wchar_t_type_overrun case the `bound` is taken from
R49 (the struct-total 32), and the R362 v2 logic
multiplies by the *struct* `pointee()`'s element size
which doesn't apply (the struct has no pointee). So
`boundBytes = 32` (no multiplication), sourceName
`memmove-size=64 bound=32` — same as before.

The R362 v2 fix is reverted; the OobReverseValidate v1
change stays.

## Real fix site: BufferSizeSummary GEP-aware size

The actual fix has to resolve the struct-field
projection GEP inside `BufferSizeSummary.sizeOf` so
that `sizeOf(structCharVoid.charFirst)` returns the
field's element count (16) and the R361-v1-style byte
multiplication gives 64. This is a `BufferSizeSummary`
change, not an `OutOfBoundsChecker` change:

1. When `dstVar`'s def is a `GetElementPtr` whose
   `indices[0]` is a constant 0 (or absent) and whose
   `base` is a struct local with a known field layout,
   return the field's element count instead of
   `UNKNOWN_BOUND`.
2. The field size comes from the struct layout the TAC
   already records (the R9.3 `TacType.Struct` carries
   `sizeBytes`; the field-level layout would need a
   small extension if the TAC doesn't already track it).
3. With `bound = 16` (element count) the R361 v1 byte
   multiplication gives 64, the R362 v2 sourceName fix
   emits `memmove-size=64 bound=64`, and the
   `OobReverseValidate` `N <= M` (already in place from
   R362 v1) drops the path. The GoodSink becomes a TN.

This is R363 work. It needs:

- `BufferSizeSummary.sizeOf` walks the GEP
- `TacType.Struct` field layout (possibly a new
  `TacType.Struct` shape with `fields: List<(name,
  type, offset, sizeBytes)>`, or a side table)
- A small unit test that constructs a struct with a
  `wchar_t[N]` field, GEPs into it, and asserts
  `sizeOf` returns the field size.

Expected lift once R363 lands:

- CWE-121 `wchar_t_type_overrun_`: TP=36 FP=36 → TP=36 FP=0
- CWE-122 `wchar_t_type_overrun_`: TP=36 FP=36 → TP=36 FP=0
- CWE-121 CWE-805 struct family (-12 FN, R362 v1
  predicted this; if R363's struct-field size is also
  applied to checkPointerArithmetic, the `CWE805_struct
  _alloca_` / `_declare_` buckets may also improve).
- No TP loss on any other bucket (R362 v1 + R362 v2
  both kept `bound` semantics intact for the
  element-index path).

## Summary of session output

| Round | Files touched | Net metric | Status |
|-------|---------------|-----------|--------|
| R361 v1 | `OutOfBoundsChecker.checkCallSize` (revert) | 0 (reverted) | FAILED |
| R361 doc | `R361-OOB-CALLSIZE-UNIT-FAILED-2026-08-06.md` | — | written |
| R362 v1 | `OobReverseValidate` 3-regex split | 0 (correct logic, wrong site) | preserved |
| R362 v1 doc | `R362-OOB-REVERSE-VALIDATE-2026-08-06.md` | — | partially correct (kept) |
| R362 v1 test | `R362OobReverseValidateSizeEqBoundTest` 9 cases | 9/9 pass | kept |
| R362 v2 | `OutOfBoundsChecker.checkCallSize` sourceName bytes | 0 (reverted) | reverted |
| R362 doc | `R362-OOB-FAILED-PARTIAL-2026-08-06.md` (this file) | — | written |

Test count: **786/786 pass**, 0 regression. R363 is the
next round (BufferSizeSummary GEP-aware size).
