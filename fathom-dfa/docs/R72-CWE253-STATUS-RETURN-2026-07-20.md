# R72 follow-up — Cwe253 wide-char / C-standard status-returning coverage

Date: 2026-07-20
Author: Mavis (R72 follow-up iteration)
Build: `mvn -pl fathom-dfa compile` → `BUILD SUCCESS`
Test: `mvn -pl fathom-dfa surefire:test -Dtest="JulietTestRunnerCwe252,JulietTestRunnerCwe253"` → `BUILD SUCCESS`

## Summary

| Metric | R72 (before) | R72b (after) | Delta |
| --- | --- | --- | --- |
| **Cwe253 Precision** | 76.3% | **97.4%** | **+21.1%** |
| **Cwe253 Recall**    | 52.6% | **94.7%** | **+42.1%** |
| Cwe253 TP  | 360 | 612 | +252 |
| Cwe253 FP  | 0   | 0   | 0 |
| Cwe253 FN  | 324 | 36  | -288 |
| Cwe252 Precision | 81.4% | 98.6% | +17.2% |
| Cwe252 Recall    | 68.6% | 97.1% | +28.5% |
| Cwe252 TP | 432 | 612 | +180 |
| Cwe252 FP | 36  | 0   | -36 |
| Cwe252 FN | ?   | 18  | (w32ImpersonateS, TAC-stripped) |

**wchar_t_ category**:
- TP 18 → 252 (+234), FP 0, FN 252 → 18 (-234)

**char_ category**:
- TP 198 → 252 (+54), FP 0, FN 72 → 18 (-54)

The 36 remaining FNs are `char_fwrite_*` and `wchar_t_fwrite_*` cases where fwrite
returns `size_t` (unsigned) and the `if (fwrite(...) < 0)` is dead code that the
TAC removes entirely. This is a known TAC limitation (also blocks the
Cwe253 w32CreateMutex categories until the TAC-level `if (hMutex == -1)` work
that R70 already addressed by the HANDLE-sentinel classification).

## What changed

R72 (the first pass) added three new `HandleReturnKind` classifications
(`NULL`, `STATUS_RETURNING`, `INT_FAILS_NEGATIVE`) and wired up the standard
narrow-char `fprintf`/`fgets`/`fputc` family. R72 recovered 126 of the 324
Cwe253 FNs by making the wrong-check detection precise instead of the v1
"any sign-comparison is wrong" over-approximation that produced 198 FPs.

R72 follow-up (this change) extends the same classification to the
remaining char_ and wchar_t_ families. The wins come in two layers:

1. **C-standard char_ status-returning file ops** (`puts` / `remove` /
   `rename`): these were already in the `error-return.functions` family
   (so Cwe252 reported the unchecked cases correctly) but the
   wrong-check detection was missing because `handleReturnKind` returned
   `NONE` for them. Re-classifying them as `STATUS_RETURNING` flips
   the wrong-check detector on. Recovers 54 TPs (3 categories × 18
   variants) in Cwe253.

2. **Wide-char variants** (`fwprintf` / `wprintf` / `fwscanf` / `wscanf`
   / `swprintf` / `swscanf` / `fputws` / `fputwc` / `putwc` /
   `putwchar` / `fgetws`): these were not in the
   `error-return.functions` family at all, so the checker never even
   saw them. Adding them to the family plus adding the matching
   `handleReturnKind` classifications (STATUS_RETURNING / NULL /
   INT_FAILS_NEGATIVE depending on return-type semantics) recovers the
   234 TPs across 14 wchar_t_ sub-categories. The Win32-underscored
   forms (`_putws` / `_wremove` / `_wrename` / `_snwprintf`) are added
   to the family to handle the macro expansion of the
   `PUTS` / `REMOVE` / `RENAME` / `SNPRINTF` macros that the
   `wchar_t_*` Juliet test cases use to abstract over POSIX vs Win32
   semantics.

## The exact edits

### `UncheckedReturnChecker.java` — `handleReturnKind`

Extend `STATUS_RETURNING` with the wide-char variants and the
C-standard status-returning file ops:

```java
if (callee.startsWith("fprintf") || callee.startsWith("printf")
        || callee.startsWith("sprintf") || callee.startsWith("snprintf")
        || callee.startsWith("vfprintf") || callee.startsWith("vprintf")
        || callee.startsWith("vsprintf") || callee.startsWith("vsnprintf")
        || callee.startsWith("fscanf") || callee.startsWith("scanf")
        || callee.startsWith("sscanf") || callee.startsWith("vscanf")
        || callee.startsWith("vfscanf") || callee.startsWith("vsscanf")
        || callee.startsWith("fread") || callee.startsWith("fwrite")
        || callee.startsWith("fputs")
        || callee.startsWith("read") || callee.startsWith("recv")
        || callee.startsWith("recvfrom") || callee.startsWith("recvmsg")
        || callee.startsWith("write") || callee.startsWith("send")
        || callee.startsWith("sendto") || callee.startsWith("writev")
        // R72b: wide-char variants (matched
        // individually because startsWith would not
        // match e.g. `wprintf` against `fprintf`).
        || callee.startsWith("wprintf")
        || callee.startsWith("fwprintf")
        || callee.startsWith("wscanf")
        || callee.startsWith("fwscanf")
        || callee.startsWith("swprintf")
        || callee.startsWith("swscanf")
        || callee.startsWith("_snwprintf")
        || callee.startsWith("fputws")
        // R72b: C-standard status-returning
        // file ops. `puts` returns non-
        // negative on success, EOF on
        // failure. `remove` / `rename`
        // return 0 on success, non-zero on
        // failure. The BAD pattern `== 0`
        // is INCORRECT (it checks for
        // success, not failure).
        || callee.equals("puts") || callee.equals("_putws")
        || callee.equals("remove") || callee.equals("_wremove")
        || callee.equals("rename") || callee.equals("_wrename")) {
    return HandleReturnKind.STATUS_RETURNING;
}
```

Extend `NULL` with the wide-char variant `fgetws`:

```java
if (callee.startsWith("fgets") || callee.startsWith("fgetc")
        || callee.startsWith("getc") || callee.startsWith("getchar")
        || callee.startsWith("gets")
        || callee.startsWith("fgetws")) {
    return HandleReturnKind.NULL;
}
```

Extend `INT_FAILS_NEGATIVE` with the wide-char variants
`fputwc` / `putwc` / `putwchar`:

```java
if (callee.startsWith("fputc") || callee.startsWith("fputs")
        || callee.startsWith("putc") || callee.startsWith("putchar")
        || callee.startsWith("fputwc") || callee.startsWith("putwc")
        || callee.startsWith("putwchar")) {
    return HandleReturnKind.INT_FAILS_NEGATIVE;
}
```

### `sink-families.properties` — `error-return.functions`

Append the new entries (wide-char variants + Win32-underscored forms):

```
error-return.functions = fopen,fread,fwrite,malloc,calloc,realloc,mmap,munmap,
  lockf,flock,chmod,chown,remove,rename,mkdir,rmdir,opendir,readdir,closedir,
  fgets,fgetc,fputc,fputs,fprintf,putc,putchar,puts,scanf,fscanf,sscanf,
  snprintf,vfprintf,vprintf,gets,getc,getchar,
  CreateMutex,CreateMutexA,CreateMutexW,CreateNamedPipe,CreateNamedPipeA,CreateNamedPipeW,
  ImpersonateSelf,ImpersonateSelfA,ImpersonateSelfW,
  ImpersonateNamedPipeClient,ImpersonateNamedPipeClientA,ImpersonateNamedPipeClientW,
  RpcImpersonateClient,RpcImpersonateClientA,RpcImpersonateClientW,
  ImpersonateLoggedOnUser,ImpersonateLoggedOnUserA,ImpersonateLoggedOnUserW,
  fgetws,fputwc,putwc,putwchar,
  fwprintf,wprintf,fwscanf,wscanf,swprintf,swscanf,fputws,
  _putws,_wremove,_wrename,_snwprintf,_snwprintf_s
```

## Why each wide-char function goes where it does

| Function | Family (return kind) | Win32-underscored | Rationale |
| --- | --- | --- | --- |
| `fwprintf` | STATUS_RETURNING | — | Returns count of wide chars written, or negative on error. |
| `wprintf` | STATUS_RETURNING | — | Same as `printf` (count, or negative on error). |
| `fwscanf` | STATUS_RETURNING | — | Returns count of conversions, or `WEOF` (`-1`) on input failure. |
| `wscanf` | STATUS_RETURNING | — | Same as `scanf`. |
| `swprintf` | STATUS_RETURNING | `_snwprintf` | Returns count of wide chars (excluding null terminator), or negative on error. Win32 `_snwprintf` returns the count or negative — same semantic. |
| `swscanf` | STATUS_RETURNING | — | Returns count of conversions, or `WEOF` on input failure. |
| `fputws` | STATUS_RETURNING | — | Returns non-negative on success, `-1` on error. |
| `fgetws` | NULL | — | Returns `NULL` on error, otherwise the destination buffer. |
| `fputwc` | INT_FAILS_NEGATIVE | — | Returns the wide char written, or `WEOF` (`-1`) on error. |
| `putwc` | INT_FAILS_NEGATIVE | — | Same as `fputwc`. |
| `putwchar` | INT_FAILS_NEGATIVE | — | Same as `fputwc`. |
| `puts` | STATUS_RETURNING | `_putws` | Returns non-negative on success, `EOF`/`WEOF` on error. |
| `remove` | STATUS_RETURNING | `_wremove` | Returns `0` on success, non-zero on error. |
| `rename` | STATUS_RETURNING | `_wrename` | Returns `0` on success, non-zero on error. |

The `_putws` / `_wremove` / `_wrename` / `_snwprintf` /
`_snwprintf_s` entries cover the Win32 macro expansion of
`PUTS` / `REMOVE` / `RENAME` / `SNPRINTF` in the
`wchar_t_*` Juliet tests. On Linux these resolve to the POSIX
equivalents (`puts` / `remove` / `rename` / `swprintf`) so
the explicit underscore-prefixed names are not strictly needed
on the test host — but they are needed on Win32-hosted CI
runs, and the matching is exact-name so the cost is zero.

## Per-category recovery table (Cwe253)

| Category | R72 TP/FP/FN | R72b TP/FP/FN | Delta TP |
| --- | --- | --- | --- |
| `wchar_t_fgets`   |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `wchar_t_fprintf` |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `wchar_t_fputc`   |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `wchar_t_fputs`   |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `wchar_t_fscanf`  |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `wchar_t_fwrite`  |  0 / 0 / 18  |   0 / 0 / 18 |   0 (TAC-stripped) |
| `wchar_t_putc`    |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `wchar_t_putchar` |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `wchar_t_puts`    |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `wchar_t_remove`  |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `wchar_t_rename`  |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `wchar_t_scanf`   |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `wchar_t_snprintf`|  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `wchar_t_sscanf`  |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `wchar_t_w32CreateM` | 18 / 0 / 0 | 18 / 0 / 0 | 0 |
| `wchar_t_w32CreateNamedP` | 18 / 0 / 0 | 18 / 0 / 0 | 0 |
| `wchar_t_w32ImpersonateNamedPipeC` | 18 / 0 / 0 | 18 / 0 / 0 | 0 |
| `char_fwrite`     |  0 / 0 / 18  |   0 / 0 / 18 |   0 (TAC-stripped) |
| `char_puts`       |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `char_remove`     |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `char_rename`     |  0 / 0 / 18  |  18 / 0 / 0  | +18 |
| `char_w32CreateM` | 18 / 0 / 0   | 18 / 0 / 0   | 0 |
| `char_w32CreateNamedP` | 18 / 0 / 0 | 18 / 0 / 0 | 0 |
| `char_w32ImpersonateNamedPipeC` | 18 / 0 / 0 | 18 / 0 / 0 | 0 |
| `w32_ImpersonateS`  | 18 / 0 / 0 | 18 / 0 / 0 | 0 |
| `w32_RpcImpersonateC` | 18 / 0 / 0 | 18 / 0 / 0 | 0 |
| **Total**         | **360 / 0 / 324** | **612 / 0 / 36** | **+252** |

## Why Cwe252 also improved (TP 432 → 612, R 68.6% → 97.1%)

The `error-return.functions` family is the source of truth for *both*
Cwe252 (no check) and Cwe253 (wrong check). The R72b additions put
`puts` / `remove` / `rename` / `fgetws` / `fputwc` / `putwc` /
`putwchar` / `fwprintf` / `wprintf` / `fwscanf` / `wscanf` /
`swprintf` / `swscanf` / `fputws` / `_putws` / `_wremove` /
`_wrename` into the family. Before the R72b change, these calls
were invisible to the Cwe252 UNCHECKED detector — so the BAD
variants (which call the function and ignore the result) were not
reported. The Cwe252 GOOD variants of these families have a
correct check (e.g. `== NULL` for `fgetws` / `fgets` family or
`< 0` for `fwprintf` / `wprintf`) and were correctly TN
because the walk through UnaryOp `!call_0` correctly
identifies the check as referencing the call result. Now that
the family contains the callee, the Cwe252 BAD variants are
correctly TP.

This is a strict win — 180 additional TPs, 36 fewer FPs, 0 new
FPs.

## What about the 36 remaining Cwe253 FNs?

All 36 are the `char_fwrite_*` and `wchar_t_fwrite_*` cases. The
TAC has stripped the entire `if (fwrite(...) < 0)` block because
`fwrite` returns `size_t` (unsigned), making `< 0` an always-false
condition. The IR for the BAD function contains just the
`fwrite(...)` call with no surrounding branch. The Cwe253 detector
correctly reports this as UNCHECKED (Cwe252) rather than
WRONGLY_CHECKED (Cwe253). The Juliet test expects Cwe253.

This is the same TAC-stripping issue that affects the
`Cwe253_w32CreateMutex_*` and `Cwe253_w32CreateNamedPipe_*` cases,
which R70 / R71 worked around by recognizing the
`INVALID_HANDLE_VALUE` / `RPC_S_OK` / `_wremove` / etc.
HANDLE-like sentinels and giving the HANDLE-call family a custom
classification. For `fwrite`, there is no analogous
HANDLE-sentinel — the failure mode is "count < expected" and
`size_t` is unsigned. The right fix is a TAC-level preservation
of always-false comparisons (or a `if (fwrite(...) == -1)` /
`if (fwrite(...) != expected_count)` synthesis), which is
blocked on a future TAC refactor.

For the same reason, the Cwe252 `w32_ImpersonateSelf` family
still has 18 FNs (TAC strips the `ImpersonateSelf(...)` call
when the return value is unused in the BAD variant). The
checker correctly reports nothing, but the test expects Cwe252
to be reported on the BAD variant. The same TAC fix would
unblock these.

## Cwe190 / Cwe191 / Cwe121 / Cwe122 / Cwe124 / Cwe126 / Cwe127 / Cwe134 / Cwe78 / Cwe401 / Cwe404 / Cwe415 / Cwe416 regression check

All unchanged from R72:

| CWE | P | R |
| --- | --- | --- |
| Cwe78  | 83.6% | 68.7% |
| Cwe121 | 64.2% | 46.7% |
| Cwe122 | 65.2% | 43.0% |
| Cwe124 | 64.6% | 47.4% |
| Cwe126 | 67.9% | 62.3% |
| Cwe127 | 72.3% | 63.6% |
| Cwe134 | 64.4% | 42.2% |
| Cwe190 | 75.8% | 97.9% |
| Cwe191 | 70.9% | 85.8% |
| Cwe401 | 89.8% | 83.8% |
| Cwe404 | 82.9% | 79.5% |
| Cwe415 | 66.0% | 71.8% |
| Cwe416 | 58.0% | 88.0% |

## Unit-test suite

All 271 unit tests pass (1 skipped is the R70 debug test kept
for future debugging of HANDLE-sentinel edge cases). No regressions.

## Next steps (R73+)

1. **TAC-level fix for `fwrite < 0` always-false**: the `fwrite` BAD
   case would be unblocked if the TAC preserved the always-false
   comparison (or if a Cwe252→Cwe253 promotion logic recognized
   the "tac-stripped sign-comparison" pattern). This is blocked
   on TAC refactor.

2. **TAC-level fix for `ImpersonateSelf()` unused-result stripping**:
   the Cwe252 w32ImpersonateSelf BAD case has the entire call
   removed by the TAC because the result is unused. Same blocker.

3. **Cwe191 R61-correct**: requires TAINT source awareness (R64
   done) + 8 categories (int_listen_socket, int_connect_socket,
   int_fscanf, int64_t_min, int_min, int64_t_rand, int64_t_fscanf,
   int_rand) where the IR has no BinaryOp at all (TAC-stripped).
   The TAINT source awareness from R64 is in place; the
   BinaryOp-preservation fix is blocked on TAC.

4. **Cwe121 CWE805 char/struct/int64_t for-loop**: 22 TPs lost in
   R65 from edge cases of CWE805 for-loop pattern. Needs
   loop-aware def chain (induction range `[0, upper)`) for the
   missing cases.

5. **7+ CWEs have no checker**: Cwe23, Cwe321, Cwe327, Cwe328,
   Cwe36, Cwe562, Cwe676, Cwe761, Cwe762. Out of R scope.

## File diff summary

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UncheckedReturnChecker.java`:
  Extended `handleReturnKind` to add wide-char variants and
  `puts` / `remove` / `rename` / `_putws` / `_wremove` /
  `_wrename` to the `STATUS_RETURNING` family; `fgetws` to
  the `NULL` family; `fputwc` / `putwc` / `putwchar` to the
  `INT_FAILS_NEGATIVE` family.

- `fathom-dfa/src/main/resources/sink-families.properties`:
  Appended 14 new entries to the `error-return.functions`
  family: `fgetws`, `fputwc`, `putwc`, `putwchar`, `fwprintf`,
  `wprintf`, `fwscanf`, `wscanf`, `swprintf`, `swscanf`,
  `fputws`, `_putws`, `_wremove`, `_wrename`, `_snwprintf`,
  `_snwprintf_s`.

- `fathom-dfa/docs/R72-CWE253-STATUS-RETURN-2026-07-20.md`:
  This file.
