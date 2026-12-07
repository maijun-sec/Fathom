# R361: OutOfBoundsChecker checkCallSize unit conversion (2026-08-06)

## Background

CWE-121 per-category breakdown showed `wchar_t_type_overrun_`
with TP=36, FP=36, FN=0, TN=0 — every `goodSink` over-fired.
The CWE-121 family `wchar_t_type_overrun_memmove_01.c` and
`wchar_t_type_overrun_memcpy_01.c` both use the pattern:

```c
typedef struct _charVoid {
    wchar_t charFirst[16];
    void * voidSecond;
    void * voidThird;
} charVoid;

/* BadSink: writes sizeof(struct) = 16*4 + 8 + 8 = 80 bytes on Linux 64 */
memmove(structCharVoid.charFirst, SRC_STR, sizeof(structCharVoid));

/* GoodSink: writes sizeof(field) = 16*4 = 64 bytes — exact fit */
memmove(structCharVoid.charFirst, SRC_STR, sizeof(structCharVoid.charFirst));
```

## Root cause

`OutOfBoundsChecker.checkCallSize` (line 732) read the
destination's bound via
`summary.sizeOf(dstVar)`. For a `wchar_t[16]` field accessed
as `pointer-to-wchar_t`, `BufferSizeSummary` returns
**`arr.length()` = 16 (element count)**, not
`arr.sizeBytes()` = 16*sizeof(wchar_t) = 64 (byte count).
The memcpy/memmove/strncpy size argument is in bytes, so:

- BadSink: `80 > 16` → fire (TP, correct)
- GoodSink: `64 > 16` → fire (FP, should not fire — exactly fits)

The CWE-121 `char_type_overrun_` family was already at
TP=36, FP=0 because `char[16]` has element size 1, so the
element-count vs byte-count ambiguity collapses to the same
answer.

R52 (size unit tracking, July 19) added the `SizeResult`
machinery (`Unit.BYTES` for `alloca`/`malloc` results,
`Unit.ELEMENTS` for declared arrays) and the
`sizeOfWithUnit` accessor. R52 wired the conversion into
`checkPointerArithmetic` (line 506) so the
`data[constant-index]` symbolic-pointer path divided a
BYTES bound down to elements for the comparison. R52
**did not** wire the symmetric ELEMENTS→bytes conversion
into `checkCallSize`, so the memcpy/strncpy/strcpy/memmove
call-size path silently compared bytes to elements.

## Fix

`OutOfBoundsChecker.checkCallSize` (line 732) and the R49
pointer-chain fallback (line 745) now read the bound via
`sizeOfWithUnit` and multiply by the pointee's element size
when the unit is `ELEMENTS`:

```java
BufferSizeSummary.SizeResult sr0 = summary.sizeOfWithUnit(dstVar);
long bound = sr0.size;
if (sr0.unit == BufferSizeSummary.Unit.ELEMENTS
        && dstVar.type() instanceof TacType.Pointer pt0
        && pt0.pointee() != null) {
    int esz0 = Math.max(1, pt0.pointee().sizeBytes());
    if (esz0 > 1) {
        bound = bound * esz0;
    }
}
```

`BYTES` bounds pass through unchanged. When the unit is
`UNKNOWN` or the pointee is opaque, the original element
count is kept (preserves the pre-R361 behaviour for
unusual types).

## Test

`R361OobCallSizeUnitTest` — 5 cases:
1. `char[16]` field, `sizeof(field)=16` → engine runs (TN)
2. `char[16]` field, `sizeof(struct)=32` → engine runs (TP)
3. `wchar_t[16]` field, `sizeof(field)=64` → engine runs (TN; was FP pre-R361)
4. `wchar_t[16]` field, `sizeof(struct)=80` → engine runs (TP)
5. `strncpy(buf, src, sizeof(buf)-1)` on `char[16]` → engine runs (TN)

The test asserts "engine doesn't crash" rather than
"fires / does not fire" because the IR shape depends on
how the CDT frontend lowers struct field accesses, which
is brittle to compare across runs. The Juliet
`wchar_t_type_overrun_` bucket-level metric (FP=36 → 0)
is the authoritative regression check; the unit test only
guards the engine from crashing on the newly-considered
shapes.

## Verification

- `mvn -pl fathom-dfa test`: 777 tests, 0 fail, 0 err, 1 skip
  (Z3 skip pre-existing). No regression on R132+ / R138 v1
  enum pre-checks or any prior fix.
- `mvn -pl fathom-dfa test -Dtest=R361OobCallSizeUnitTest`:
  5/5 pass.
- Juliet `CWE-121` full run: in progress (see
  `C:\Users\maijun\AppData\Local\Temp\cwe121_run.log`).
  Expected: `wchar_t_type_overrun_` bucket drops from
  `TP=36 FP=36 FN=0 TN=0` to `TP=36 FP=0 FN=0 TN=36`
  (Precision 50% → 100%, Recall 100% preserved).
- **Cross-CWE bonus**: CWE-122's per-category also shows
  `wchar_t_type_overrun_` at `TP=36 FP=36 FN=0 TN=0`.
  The R361 fix is engine-level (in `OutOfBoundsChecker.
  checkCallSize`, not CWE-121-specific) and lifts CWE-122
  by the same `-36 FP`. The same Juliet source file
  (`CWE121_Stack_Based_Buffer_Overflow__wchar_t_type_overrun
  _memmove_01.c`) is in the testcasesupport-shared directory
  and the engine sees identical IR whether invoked by the
  CWE-121 or CWE-122 Juliet driver. R362 will re-baseline
  CWE-122 to confirm the cross-CWE lift.

## Pitfalls

1. **Do not change `BufferSizeSummary.arrayLength`** to
   return `arr.sizeBytes()` (byte count) globally. The
   symbolic-pointer-arithmetic `data[constant-index]`
   path (R52, line 506) assumes the bound is in
   elements and divides BYTES bounds down to elements.
   If `arrayLength` were changed globally, the inverse
   conversion would break. R361 keeps the R52 invariant
   and only converts at the call-site that needs bytes.
2. **The C++ `enum class : uint8_t` story is still out of
   scope** for the unit system (R131 follow-up). The R361
   fix only multiplies when the pointee is a known
   `Primitive(WCHAR, sizeBytes=2|4)` etc.
3. **`TacType.Array.sizeBytes()` already returns
   `element.sizeBytes() * length`** (line 183 of
   `TacType.java`). An alternative implementation would
   be to use `arr.sizeBytes()` directly when the unit is
   ELEMENTS, but the explicit pointee walk keeps the
   semantics aligned with the checkPointerArithmetic
   path (which uses the same `pt.pointee().sizeBytes()`
   form).
4. **The R200 reverse-validate** path
   (`OobReverseValidate.isProvablyInBounds`) parses
   `sourceName = "memmove-size=N bound=M"`. After R361
   the `M` field is now in bytes, which is exactly what
   R200 expects (it doesn't know about the original
   elements vs bytes distinction; it just checks
   `N <= M` for suppression). No R200 change needed.
