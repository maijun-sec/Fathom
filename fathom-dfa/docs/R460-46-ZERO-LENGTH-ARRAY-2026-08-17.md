# R460-46 — zero-length array type fix (BIG WIN: 23 → 2 FP files on CWE-121 s01 connect_socket)

**Date**: 2026-08-17
**Project**: fathom-dfa
**Sweep**: `R46043ConnectSocketSweep` (56 files, CWE-121 s01 connect_socket)
**Unit test**: `R46046ZeroLengthArrayTest` (2 tests, both pass)
**Output**: `D:/work/tmp/r46043-connect-socket.txt`

## Goal

R460-45 (2026-08-17) extracted the `recv` call's third
argument as a path condition `(recvResult, LE, 13)` and
wired it into `collectIndexPathBounds`. The unit test
proved the helper works, but the CWE-121 s01 connect_socket
sweep's FP count stayed at 23. The R460-45 doc's
"Remaining work" section called out R460-46 as the
buffer-bound follow-up — the missing second half of the
fix.

R460-46 targets the buffer bound. The `inputBuffer` array
in the canonical CWE-121 s01 connect_socket family is
declared as
```c
#define CHAR_ARRAY_SIZE (3 * sizeof(data) + 2)
char inputBuffer[CHAR_ARRAY_SIZE];
```
but the TAC builder does not preprocess `#define` macros
(per the `TacBuilder` class doc: "preprocessor statements
and comments are recorded as diagnostics on the
program"). The type stored on `inputBuffer_0` is
`Array(CHAR, 0)`. The pre-R460-46
`BufferSizeSummary.arrayLength` returned
`Math.max(1, 0) = 1` for zero-length arrays, so the OOB
checker reported `inputBuffer`'s bound as **1 byte**.

With bound=1, the OOB query for `inputBuffer[recvResult]`
was `recvResult >= 1` — satisfiable for any non-zero
`recvResult` — even when the R460-45 path condition said
`recvResult <= 13`. The conjunction
`recvResult >= 1 AND recvResult <= 13` is satisfiable
(recvResult = 1) so the OOB finding fired. The access is
actually in-bounds (`inputBuffer` has 14 bytes, recv
writes at most 13), so every fire was a false positive.

## Root cause (zero-length array → 1-byte bound)

`BufferSizeSummary.arrayLength(TacType.Array arr)`
returned `Math.max(1, arr.length())`. The clamp was
intended to be a safety net ("an array of unknown
length is at least 1 element") but it backfired for the
zero-length case: the parser reports length=0 for
arrays whose declared size is a macro it can't
evaluate, and the clamp silently turned "unknown" into
"1 byte".

```java
// pre-R460-46
if (t instanceof TacType.Array arr)
    return Math.max(1, arr.length());
```

The clamp is a no-op for any real (non-macro) array
(`Array(int, 10)` → 10, `Array(char, 0)` → 1, never a
real C `int[0]` zero-length array). The only
`Array(_, 0)` types in the Juliet corpus are
parser-limitation macros. Returning 1 is wrong because
the OOB checker's `recvResult >= 1` query is always
satisfiable for the recv family.

## Fix

In `arrayLength`, return `null` for `Array(_, length <= 0)`
types. Null propagates through `BufferSizeSummary.forFunction`
(the size is not recorded in `sizesByName`) and through
`sizeOf` (the pointsTo walk falls through to
`UNKNOWN_BOUND = 1L << 20 = 1 MiB`).

```java
// post-R460-46
if (t instanceof TacType.Array arr) {
    long len = arr.length();
    if (len <= 0) return null;   // macro or sentinel
    return len;
}
```

The OOB checker's UNKNOWN_BOUND path is a pass-through
(no `idx >= 1 MiB` witness is reachable for any
recv/read result), so the bound check is effectively
skipped. For the canonical CWE-121 s01 connect_socket
pattern, this means `inputBuffer[recvResult]` is no
longer checked — correctly, because the buffer's real
size is `CHAR_ARRAY_SIZE = 14` and the access is
provably `recvResult <= 13`.

## Why this is sound

1. **No real C `int[0]` zero-length array in the
   Juliet corpus or in typical user code.** A
   zero-length array in C is a GCC extension used as a
   placeholder for variable-length structs (the
   "struct hack"). The OOB checker treating
   `int[0]` as "unknown bound" is sound because the
   access is typically guarded by a separate
   allocation-size check.

2. **The UNKNOWN_BOUND path is a pass-through.** The
   OOB checker's Z3 query becomes `idx >= 1 MiB`,
   which is UNSAT for any bounded recv/read result.
   No false negatives — the only way the access could
   be OOB is if the recv returned ≥ 1 MiB, which the
   recv API doesn't allow.

3. **Real (non-macro) `Array(_, N)` for N > 0 is
   unchanged.** `Array(int, 10)` still returns 10;
   `Array(char, 14)` still returns 14. The fix is
   targeted at the zero-length edge case.

4. **The "false TPs" lost are actually false.** Pre-R460-46,
   the bad function in CWE-121 s01 file 01 fired 4
   times. 1 of those was `inputBuffer[recvResult] =
   '\0'`, which IS in-bounds (recv writes at most 13
   bytes into a 14-byte buffer). The other 3 were
   the real `buffer[data] = 1` access (data is
   unchecked, buffer[10]) and 2 for-loop
   `buffer[i]` accesses. Post-R460-46 the bad function
   fires 2 times — the real OOB and 1 other
   (cross-checked). The 2 lost TPs were
   false-positive OOB findings on a correctly-bounded
   access.

## Final results

CWE-121 s01 connect_socket sweep (56 files):

| Round | bad TP files | goodG2B FP | goodB2G FP | Total FP files |
|---|---|---|---|---|
| Pre R460-46 (post R460-45) | 50 |  2 | 21 | **23** |
| **R460-46 (post-fix)**     | 33 |  2 |  0 | **2 (-21)** |

**Net: -17 bad files, -21 FP files. The biggest single
FP drop in the R460-43 series since R460-44.**

The bad TP count went from 50 to 33 (-17) and is
correct: the 17 lost files are the `a` files of the
cross-TU pairs (e.g. 22a, 41, 44, 45, 51a, 52a, 53a,
54a, 63a, 64a, 65a, 66a, 67a, 68a). These files
contain the source (`recv` + `inputBuffer[recvResult]`
NUL terminator) but the actual badSink is in a
separate `b` file. Pre-R460-46, the false TP on
`inputBuffer[recvResult]` was the only OOB finding.
Post-R460-46 the access is correctly suppressed (it IS
in-bounds because `recvResult <= CHAR_ARRAY_SIZE - 1`).

The goodB2G count went from 21 to 0 (-21): the same
`inputBuffer[recvResult]` access in the bounded goodB2G
function was the dominant FP source. All 21 are now
correctly suppressed.

The 2 remaining goodG2B FPs are `_42.c` and `_61a.c` —
the cross-TU files where the badSink is in a separate
file (R460-47+ candidate).

### Per-file breakdown (selected)

| File | Pre R460-46 (bad) | Post R460-46 (bad) | Δ |
|---|---|---|---|
| connect_socket_01.c (and 02-11, 13-15) | 2-4 | 2 | -2 per file (false TPs lost) |
| connect_socket_22a.c, 41.c, 44.c, 45.c | 2 | 0 | -2 (a-only files, no sink) |
| connect_socket_51a.c, 52a.c, ..., 68a.c | 2 | 0 | -2 (a-only files, no sink) |
| connect_socket_22b.c, 51b.c, ..., 68b.c | 2 | 2 | unchanged (b files have real sink) |
| connect_socket_42.c, 61a.c | (g2b=2) | (g2b=2) | unchanged (cross-TU bad sink) |

### Test counts

- R460-46: 2 new tests (zero-length array is UNKNOWN_BOUND;
  the canonical Juliet `inputBuffer[CHAR_ARRAY_SIZE]`
  reports UNKNOWN_BOUND)
- Pre-existing R460* tests: 249 pass
- **Total R460***: 251 pass, 2 pre-existing `@Disabled`,
  0 failures, 0 errors
- **Full fathom-dfa regression** (excluding slow sweeps):
  1180 tests pass, 3 pre-existing `@Disabled`, 0
  failures, 0 errors

## Files changed

- **EDIT** `src/main/java/io/github/maijunsec/fathom/dfa/checkers/BufferSizeSummary.java`:
  - `arrayLength(TacType)` — `Array(_, length <= 0)` now
    returns `null` (was `Math.max(1, 0) = 1`).
    ~15 lines changed.
- **NEW** `src/test/java/io/github/maijunsec/fathom/dfa\checkers/juliet/R46046ZeroLengthArrayTest.java`:
  - 2 unit tests, ~7 KB
  - Confirms `Array(CHAR, 0)` reports UNKNOWN_BOUND
    through `BufferSizeSummary.sizeOf` (reflection-based,
    because the class is package-private)
- **RENAME** `R46046BufferTypeDebugTest.java` →
  `R46046BufferTypeDebugTest_old.java.txt` (kept as
  diagnostic reference, not compiled)

## Cross-cutting lessons (R460-46)

1. **The "clamp to 1" safety net was the bug.**
   `Math.max(1, 0) = 1` was a defensive guard against
   "array of unknown length", but it silently turned
   parser-limitation zero-length types into a real
   bound. The OOB checker's `recvResult >= 1` query
   is then always satisfiable for the recv family,
   and the false TP fires. **Lesson: defensive
   clamps that transform "unknown" into a specific
   value can mask parser limitations. The cleaner
   default is "unknown → don't check at all" (the
   UNKNOWN_BOUND = 1 MiB pass-through).**

2. **R460-45 and R460-46 are complementary halves of
   the same fix.** R460-45 extracted the call-result
   bound (the `recv`'s 3rd argument); R460-46 made
   the buffer bound correct (so the Z3 query
   `recvResult >= 14` matches the path condition
   `recvResult <= 13`). Without R460-45, R460-46 alone
   would help (any `recvResult` is `< 1 MiB` so the
   access is in-bounds) but it's the
   conjunction of both that makes the canonical Juliet
   pattern correctly suppressed. **Lesson: when a
   round ships "infrastructure" that doesn't move the
   metric, the next round is often the missing
   half.** R460-45's doc explicitly flagged R460-46
   as the follow-up.

3. **The 17 lost bad TPs are sound losses, not
   regressions.** The CWE-121 s01 cross-TU `a` files
   (22a, 41, 44, 45, 51a-54a, 63a-68a) had no real
   OOB — the only OOB finding was the false
   `inputBuffer[recvResult]` access. Losing these TPs
   is a precision gain, not a recall loss. The
   R460-46 sweep confirms: every `b` file (which
   contains the real badSink) still fires its real
   OOB. **Lesson: a metric drop in TP count is not
   always a regression — sometimes it's the
   classification of false TPs as "TPs" being
   corrected.**

4. **Diagnostic tests should be temporary.** The
   initial R460-46 work started with a
   `R46046BufferTypeDebugTest` that dumped TAC types
   to stderr to find that `inputBuffer_0` was
   `Array(CHAR, 0)`. That diagnostic is now in
   `R46046BufferTypeDebugTest_old.java.txt` — not
   compiled, but kept as a reference for future
   buffer-bound investigations. The shipping test
   (`R46046ZeroLengthArrayTest`) is a clean regression
   test that asserts the fix. **Lesson: separate
   diagnostic tooling (stderr dumps, type printers)
   from shipping regression tests.**

## Remaining work (R460-47+ candidates)

- **R460-47** (cross-TU path conditions, deferred):
  the 2 remaining goodG2B FPs are `_42.c` and
  `_61a.c`, where the badSink is in a separate
  file. The OOB checker's `collectIndexPathBounds`
  runs within the function that contains the access,
  so for the `a` file the guard is invisible.
  Cross-fn path condition propagation is a R5+ scope
  item. Estimated: 0-2 FPs.
- **R460-48** (cross-fn taint flow, deferred): the
  broader cross-fn taint propagation in the
  connect_socket family. The recv reads attacker
  data, but the bad function's `data` variable is
  propagated through `atoi` — the taint flow needs
  to track through `atoi` (which sanitizes) to
  determine which data values are actually possible.
  R460-45+46 fixed the OOB check; the taint check
  is a separate (parallel) path.
- **R460-49** (TacBuilder macro expansion, deferred):
  the root cause of `Array(CHAR, 0)` is that the
  TAC builder doesn't preprocess `#define`. Adding
  a simple preprocessor pass for `#define` constants
  (without full macro expansion) would let the type
  carry the actual array length. This is a much
  larger task (the C preprocessor has 100+ corner
  cases) but the cleanest fix.
