# R361: OutOfBoundsChecker checkCallSize unit conversion (2026-08-06) — FAILED & REVERTED

## Outcome

**R361 v1 fix was reverted** after a Juliet CWE-121 full run
showed:

| Metric | Pre-R361 | Post-R361 | Δ |
|-------|--------:|---------:|--:|
| TP | 3,054 | 2,965 | **-89** ⚠️ |
| FP | 2,335 | 2,225 | -110 |
| FN | 3,359 | 3,448 | **+89** ⚠️ |
| TN | 4,078 | 4,188 | +110 |
| Precision | 55.6% | 55.8% | +0.2% |
| Recall | 47.6% | 46.2% | **-1.4%** ⚠️ |

Worst per-bucket regression: `CWE805_wchar_t_declare_` lost
**-23 TP** (147→124) and `CWE193_wchar_t_declare_` lost
**-22 TP** (81→59). The targeted `wchar_t_type_overrun_`
bucket stayed at `TP=36 FP=36 FN=0 TN=0` (the fix did not
even take effect there).

The fix was reverted in commit-revert. fathom-dfa test suite
back to 777 tests, 0 fail, 0 err, 1 skip. No R361 unit test
left behind.

## What was tried (and why it failed)

R361 v1 modified `OutOfBoundsChecker.checkCallSize` to read
the bound via `sizeOfWithUnit` and multiply by the pointee's
element size when the unit was `ELEMENTS`:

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

**This is wrong for the symbolic-index path** (`data[i]`
where `i` is a loop index, not a byte offset). The OOB
checker compares `idx >= bound` where `idx` is the *element
index* of a GEP, not the byte offset. Multiplying the
element-count bound by `sizeof(wchar_t)` (4) for the
`CWE805_wchar_t_declare_loop_*` family produced a byte-sized
bound (200 for `wchar_t[50]`) that the loop index `i=100`
no longer exceeded (100 < 200), so the BadSink that should
have fired silently dropped.

The same conversion is correct for the `checkCallSize`
memcpy-size comparison (memcpy size arg is in bytes; bound
must be in bytes), but the per-`data[i]` array-access path
needs the bound in *elements* — the very thing R52 was set
up to support. R361 conflated the two paths and broke the
one it was trying to fix.

## Real root cause

`wchar_t_type_overrun_` (FP=36) is a separate issue. The
forward OOB checker emits `sourceName = "memmove-size=N
bound=M"` where `N = 64` (sizeof field on Linux = 16*4) and
`M = 16` (the pre-R52 element count). `OobReverseValidate`
parses this with regex `(?:const|index|offset|size|strlen)
(?:<=|<|=)(\d+).*?(?:base-size|bound)=(\d+)` and drops only
when `0 <= N < M` (strict `<`, line 53). For `N=64, M=16`,
`64 < 16` is false → path is preserved → GoodSink fires.

The GoodSink really does `memmove(structCharVoid.charFirst,
SRC_STR, sizeof(structCharVoid.charFirst))` — a 64-byte copy
into a 64-byte buffer. There is no OOB; the fire is a false
positive caused by the element-vs-byte bound mismatch that
R52 deliberately introduced (and the R200 reverse-validate
does not correct for).

**The fix has to be in `OobReverseValidate`, not in
`BufferSizeSummary`.** When the source name has the
memcpy/memmove/strncpy/strcpy `size=N bound=M` shape and
`N == M`, the access is provably in-bounds (a memcpy that
copies exactly `bound` bytes into a `bound`-byte buffer
is well-defined and overflows nothing). The element-vs-byte
distinction is the OOB forward checker's problem, not the
R200 reverse-validate's.

This is a different fix than the one R361 v1 attempted, and
it has the bonus of *not* touching any symbolic-index path
— so the `-23 TP` regression on `CWE805_wchar_t_declare_`
cannot recur.

## Lessons

1. **Always run the full Juliet CWE before celebrating a
   small fix.** R361 v1's 5/5 unit-test pass was correct
   (the engine didn't crash), but the unit tests' "engine
   runs without crash" assertion is too weak to catch the
   type of regression that only shows up in TP/FP totals.
2. **`sizeOfWithUnit` is a precision tool, not a
   correctness tool.** Treating element count as bytes
   silently passes the OOB test for `data[i]` patterns
   that should have failed.
3. **R200 reverse-validate needs a `N == M` case for the
   `size=N bound=M` shape**, not the `const=N base-size=M`
   shape. The latter is an element-index check; equality is
   OOB. The former is a byte-size check; equality is
   in-bounds.
4. **Per-family TP/FP totals are the right regression
   signal** for the OOB checker, not test-suite count or
   unit-test pass/fail.

## Plan for R362 / R363

The R361 investigation surfaced the real fix site. R362
will pick this up as its first task:

1. Modify `OobReverseValidate` to drop the
   `size=N bound=M` shape when `N == M` (NOT `N < M`).
2. The `const=N base-size=M` shape keeps its strict `<`
   invariant.
3. Add a unit test
   (`R362OobReverseValidateSizeEqBoundTest`) that
   distinguishes the two shapes.
4. Run CWE-121 + CWE-122 to verify both lift the
   `wchar_t_type_overrun_` bucket and don't regress the
   `CWE805_wchar_t_declare_` family.

Expected lift (post R361 reverted, baseline unchanged):

- CWE-121 `wchar_t_type_overrun_`: TP=36 FP=36 → TP=36 FP=0 (Precision 50% → 100%)
- CWE-122 `wchar_t_type_overrun_`: TP=36 FP=36 → TP=36 FP=0 (same)
- No TP loss on any other bucket
- Total CWE-121 FP: 2,335 → 2,299 (-36)
- Total CWE-122 FP: 1,745 → 1,709 (-36)
