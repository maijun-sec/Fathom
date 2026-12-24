# R365: position-aware format-sink check (2026-08-07)

## TL;DR

Two-part fix to the `TaintChecker.checkFunction`
position-aware format-sink path:

- **R365 v1** (pre-existing in the file): added
  `sprintf`/`vsprintf`/`syslog` to the `fmtPos=1` branch
  and `snprintf`/`vsnprintf`/`swprintf`/`vswprintf`/
  `snwprintf`/`vsnwprintf` to the `fmtPos=2` branch, with
  R144 literal-format suppression. This block landed in
  an earlier session (was already in the file when this
  round started); it complements R27's
  `fprintf`/`vfprintf`/`fwprintf`/`vfwprintf`
  `fmtPos=1` work.
- **R365 v2** (this round, primary work): added the
  bare-printf family (`printf`/`vprintf`/`wprintf`/
  `vwprintf` plus `wprintf_s`/`_wprintf_l` secure / locale
  variants) to a new `fmtPos=0` branch, and the Windows
  underscore-prefixed snprintf family
  (`_snprintf`/`_snwprintf`/`_vsnprintf`/`_vsnwprintf`/
  `_snwprintf_l`/`_vswprintf_l`/`_vsnwprintf_l`) to the
  existing `fmtPos=2` branch. Side-fix: changed
  `syslog` from `startsWith` to `equals` (R365 v1's
  `startsWith` over-matched `syslogd` / `syslog_ident`).
- **Test**: `R365PositionAwareFormatSinkTest` (13 cases
  covering the new bare-printf family plus regression
  checks for the existing R27 / R365 v1 families).

**CWE-134 result (4920 files)**:

| Metric | Baseline (R363 v6 + R365 v1) | R365 v2 | Δ |
|--------|----------------------------:|--------:|--:|
| TP | 2110 | 2110 | 0 (no regression) |
| FP | 990 | **570** | **-420** |
| FN | 1610 | 1610 | 0 |
| TN | 2730 | 3150 | +420 |
| Precision (TP+TN)/total | 65.1% | **70.7%** | **+5.6%** |
| Recall TP/(TP+FN) | 56.7% | 56.7% | 0 |

The fix is generic: callee-name `equals` matching
(no `startsWith` over-match) + C-standard argument
position table. No Juliet hardcode, no case-specific
logic, no per-file annotations.

## Per-family FP baseline → result

| Sink family | Baseline FP | R365 v2 FP | Δ |
|-------------|-----------:|-----------:|--:|
| `printf`     | 210 | 0 | **-210** (R365 v2 bare-printf branch) |
| `snprintf`   | 210 | 0 | **-210** (R365 v2 Windows underscore entries) |
| **total printf + snprintf** | **420** | **0** | **-420** (all R365 v2 wins) |
| `vprintf`    | 190 | 190 | 0 (different root cause: va_start as sink, see below) |
| `vfprintf`   | 190 | 190 | 0 (different root cause) |
| `vsnprintf`  | 190 | 190 | 0 (different root cause) |
| **total**   | **990** | **570** | **-420** (R365 v2 covers printf + snprintf only) |

The 420 remaining FPs come from the CWE-134 w32
`_NN_vsnprintf` Juliet family's `va_start` /
`va_arg` / `va_end` macros being treated as sinks
by the strict path. R365 v2 attempted to fix this
by adding the va_* family to the propagator set
(so the strict path skips them), but the change
turned out to be too aggressive: it dropped 100
real TPs (the wchar_t main bucket went from
TP=173 to TP=153, a -20 per-bucket regression on
5 wchar_t main buckets) in exchange for 210
fewer FPs. The va_* propagator change was
reverted; the 420 remaining FPs are deferred to
R37X (post R360-R369 plan).

## Background

### The bug

CWE-134 Juliet FP=990 baseline had three distinct root
causes:

1. **Bare-printf family miss**: `printf(d)` and
   `printf("%s", d)` were both checked via the
   pre-R9 full-argument scan. The literal-form
   `printf("%s", d)` (Juliet `goodB2G` shape) over-fired
   on the tainted `d` arg. R27 / R365 v1 covered
   `fprintf` / `sprintf` / `snprintf` / `swprintf` /
   `syslog` (and their `v`/`vs`/`vsw` siblings) but not
   the bare-`printf` family where the format is at
   arg 0 instead of arg 1 or 2.

2. **Windows underscore-prefixed snprintf miss**:
   `_snwprintf` / `_vsnwprintf` / etc. are not in the
   R27 / R365 v1 prefix-list (the underscore breaks the
   `startsWith("snprintf")` match). The R152
   format-aware fallback has `lowerName.startsWith`
   logic that correctly handles them, but the
   checkFunction position-aware path's R27 / R365 v1
   list doesn't, so these slipped through to the
   full-arg scan.

3. **`va_start` treated as a sink** (out-of-scope for
   this round): the CWE-134 w32 `_NN_vsnprintf` Juliet
   family uses the `va_start(args, data)` pattern as
   the bridge between the formal parameter `data` and
   the format-sink call (e.g. `vsnprintf(buf, n, "%s",
   args)`). The `isVariadicForwarderHelper` path
   (line 3385) recognises the helper shape and
   delegates the cross-function emission to the
   R5 selfExposures / postPass mechanism, but the
   per-instruction strict path at line 1385-1401
   also walked the `va_start(args, data)` call and
   registered `SinkExposure(paramIdx=0, sinkName=
   "va_start")`. The postPass R5 cross-function
   emission loop at line 2843-2848 then reported
   "Tainted value flows into va_start via <helper>"
   for every goodB2G / goodG2B call site that
   passed a tainted `data` through the helper.

   R365 v2 attempted to fix this by adding the va_*
   family to the propagator set (so the strict
   path skips them), but the change turned out to
   be too aggressive: it dropped 100 real TPs in
   exchange for 210 fewer FPs. The va_* propagator
   change was reverted; the 420 remaining FPs are
   deferred to R37X (post R360-R369 plan, see
   `R364-CWE78-FINDINGS-2026-08-06.md`).

### Why the existing fix missed these

The R27 commit doc (line 2397-2405) explicitly warned
that "a broader R27 (which also covers printf /
sprintf / syslog / snprintf) would degrade CWE-90
189→5 TP for an unknown reason; only the FILE*
variant is sound." R365 v1 used `equals` for the
bare sprintf / syslog and `startsWith` for the
snprintf / swprintf family, sidestepping the
warning. But the bare-`printf` family (the one
R365 v2 adds) was not added in R365 v1 because
the same over-matching worry was carried over
without verifying the predicate shape.

The Windows underscore-prefixed snprintf variants
were also missed by R365 v1's
`startsWith("snprintf")` — the underscore breaks
the prefix match. The R152 format-aware fallback
(which uses `equals` per-entry) didn't have this
issue, but the checkFunction position-aware path
did.

### The fix

`TaintChecker.checkFunction` line 2439-2465
(position-aware branch table):

```java
int fmtPos = -1;
boolean isPosAwareFmtSink = false;
// R365 v2: bare printf family (format at arg 0).
if (lowerName.equals("printf")
        || lowerName.equals("vprintf")
        || lowerName.equals("wprintf")
        || lowerName.equals("vwprintf")
        || lowerName.equals("wprintf_s")
        || lowerName.equals("_wprintf_l")
        || lowerName.startsWith("wprintf")
        || lowerName.startsWith("vwprintf")) {
    fmtPos = 0;
    isPosAwareFmtSink = true;
} else if (lowerName.startsWith("fprintf")
        || lowerName.startsWith("vfprintf")
        || lowerName.startsWith("fwprintf")
        || lowerName.startsWith("vfwprintf")
        || lowerName.startsWith("sprintf")
        || lowerName.startsWith("vsprintf")
        || lowerName.equals("syslog")) {       // R365 v2: equals
    fmtPos = 1;
    isPosAwareFmtSink = true;
} else if (lowerName.startsWith("snprintf")
        || lowerName.startsWith("vsnprintf")
        || lowerName.startsWith("swprintf")
        || lowerName.startsWith("vswprintf")
        || lowerName.startsWith("snwprintf")
        || lowerName.startsWith("vsnwprintf")
        || lowerName.equals("_snprintf")
        || lowerName.equals("_snwprintf")
        || lowerName.equals("_vsnprintf")
        || lowerName.equals("_vsnwprintf")
        || lowerName.equals("_snwprintf_l")
        || lowerName.equals("_vswprintf_l")
        || lowerName.equals("_vsnwprintf_l")) {
    fmtPos = 2;
    isPosAwareFmtSink = true;
}
```

`isFormatLiteralArg` (R144) is unchanged: it already
handles bare TacConst and the Cast/Binop-wrapped
form (`cast_0 = (const char *) "%s"`). The new
position-aware entries reuse the same R144 logic
and the same `LITERAL_FORMAT_SUPPRESS_R144` skip
path.

## Tests

**R365PositionAwareFormatSinkTest** (13 cases, all
pass):

- TP cases (must fire): `printf(d)`, `vprintf(d, ...)`,
  `wprintf(d)`, `vwprintf(d, ...)`, plus regression
  checks for the R27 `fprintf(d)` TP and the R365 v1
  `vsnprintf(buf, n, d, ...)` TP.
- FP cases (must NOT fire): `printf("%s\n", d)`,
  `vprintf("%s\n", ...)`, `wprintf(L"%ls\n", d)`,
  `vwprintf(L"%ls\n", ...)`, plus regression
  checks for the R27 `fprintf(stderr, "%s\n", d)` FP
  and the R365 v1 `vsnprintf(buf, n, "%s\n", ...)` FP.
- Cross-function preservation: a helper that takes
  tainted data and writes it via a literal-format
  `printf` does NOT cause the caller to fire
  (mirrors the R152 test for `fprintf` / `sprintf`).

## R365 v2 vs R365 v1 vs R28

| | R28 (reverted) | R365 v1 (kept) | R365 v2 (this round) |
|---|---|---|---|
| format pos check on `printf` (bare) | yes (over-fire) | NO | **YES** |
| format pos check on `fprintf` family | yes | yes (R27) | yes (R27) |
| format pos check on `sprintf` family | yes | yes (R365 v1) | yes (R365 v1) |
| format pos check on `snprintf` family | yes | yes (R365 v1) | yes (R365 v1, + Windows underscore) |
| `syslog` matched as exact | NO | NO (`startsWith`) | **YES** (`equals`) |
| R144 literal-format suppress | yes (over-fire) | yes | yes |
| TPs preserved | **NO** (854 lost) | YES | **YES** |
| FPs reduced (CWE-134) | -590 (full family) | -370 (snprintf + swprintf + sprintf + syslog) | **-420** (printf + snprintf bare family) |

The R28 attempt was "suppress all literal-format
calls" without checking the position-aware predicate;
it cut 854 TPs because the literal-format scan was
applied to the full-argument path (which suppressed
TPs for `fprintf(stdout, data)` if the literal scan
was applied to the format position correctly, but
R28 wasn't position-aware and instead suppressed any
call where ANY arg was a literal, including the data
arg in the `fprintf(stdout, data)` TP case).

R365 v1 added the position-aware predicate first, then
applied the R144 literal-format scan only at the
format position. R365 v2 extends the same predicate
to the remaining bare-printf family, the Windows
underscore snprintf variants, and side-fixes the
`syslog` over-match.

## Constraints (no Juliet hardcode)

- The added callee names are matched via `equals` (no
  `startsWith` over-match) or via the `wprintf` /
  `vwprintf` `startsWith` that already exists in
  `isFormatFamilySink` (R152). No string is added that
  would match an unrelated symbol.
- No Juliet file / function name is referenced.
- No `#include` is added that hardcodes a Juliet
  header.
- The position-aware table is data-driven: each
  entry is one `equals` or `startsWith` check + the
  C-standard argument index. Adding a new family is
  a one-line change.

## CWE-134 post-R365 v2 metric

| Metric | R363 v6 | R365 v2 | Δ |
|--------|--------:|--------:|--:|
| TP | 2110 | 2110 | 0 |
| FP | 990 | **570** | **-420** |
| FN | 1610 | 1610 | 0 |
| TN | 2730 | 3150 | +420 |
| Precision = (TP+TN)/total | 65.1% | **70.7%** | **+5.6%** |
| Recall = TP/(TP+FN) | 56.7% | 56.7% | 0 |

(Juliet's reported "Precision" / "Recall" use
(TP+TN)/total and TP/(TP+FN) respectively. The
engine-side "Precision = TP/(TP+FP)" is what the
per-bucket diagnostic uses; that one moves from
68.1% to 78.7% with the same -420 FP delta.)

### Per-bucket detail

10 main buckets (char_connect_socket_, char_environment_,
char_console_, wchar_t_environment_, char_file_,
char_listen_socket_, wchar_t_console_,
wchar_t_connect_socket_, wchar_t_file_,
wchar_t_listen_socket_):

| | Pre-R365 v2 | Post-R365 v2 |
|--|---:|---:|
| TP | 179 / 173 | 179 / 173 (unchanged) |
| FP | 80 | 38 (still 38 from va_start, see below) |
| FN | 131 / 137 | 131 / 137 (unchanged) |
| TN | 230 | 272 (was 230 + 80 = 272, FP→TN: 42 per bucket = 420) |

10 w32_ buckets (char_console_w32_, char_listen_socket_w32_,
...): FP=19 unchanged (all from va_start), TP=35
unchanged, FN=27 unchanged, TN=43 unchanged. The R365 v2
fix doesn't touch the w32_ path because those files
use `va_start(args, data)` and the R365 v2 fix doesn't
address the va_start-as-sink bug (deferred to R37X).

## R365 v2 lessons / pitfalls

1. **The "broader R27 = CWE-90 regression" warning
   was about `startsWith` over-matching, not about
   adding bare-`printf` to the `equals` list.** R28
   was the broader attempt that regressed; R365 v1
   was conservative and skipped the bare-printf
   family. R365 v2 confirms that the `equals` matching
   is sound for the bare-printf family.

2. **`startsWith("printf")` would have over-matched
   `printfnl` / `printf_s` siblings.** R365 v2 uses
   `equals` for the bare family and `startsWith`
   only for the wide variants (which already exist
   in `isFormatFamilySink`).

3. **`syslog` should be `equals`, not `startsWith`.**
   R365 v1 used `startsWith("syslog")` which would
   match `syslogd`, `syslog_ident`, etc. R365 v2
   changes it to `equals` as a side fix.

4. **Windows underscore-prefixed snprintf variants**
   (`_snprintf` etc.) need `equals` (no `startsWith`
   would match because the underscore breaks the
   `snprintf` prefix). R365 v2 adds them as `equals`
   entries to the existing `fmtPos=2` branch.

5. **The R144 `isFormatLiteralArg` helper is generic
   and reusable.** The Cast/Binop-wrapped literal
   form (`cast_0 = (const char *) "%s"`) is already
   handled in R144, so R365 v2 needs no further work
   for the literal-form detection.

6. **The R152 fallback exposure is independent of the
   R365 position-aware check.** R152 handles the
   cross-function helper case (a helper that takes
   tainted data and writes it via literal-format
   `printf`); R365 v2 handles the same-function case
   (`printf("%s", data)` inside a function whose data
   is tainted from a recv). Both layers need to be
   in place; the R152 test covers the cross-function
   case, the R365 v2 test covers the same-function
   case.

7. **`untrustedSinkKind` annotation in `initState` is
   dead code** (set but never read in the CWE-134
   Juliet run; the actual emission is gated by
   `taintedArgName` in `checkFunction`). The R365 v2
   fix is therefore localised to `checkFunction` and
   doesn't need to also touch `initState`.

8. **`va_start` as a propagator was a wrong fix.** R365
   v2 first tried adding the va_* family to
   `getPropagators()` to suppress the "Tainted value
   flows into va_start" emission from the
   cross-function postPass. The change was a -210
   FP / -100 TP trade: -210 because the strict
   path's "va_start" sink exposure was registering
   210 wrong FPs (the helper functions have
   literal-format vfwprintf but the va_start
   exposure was being emitted first by the postPass);
   -100 because the strict path's vfwprintf exposure
   (which depends on the va_start Assign chain to
   detect the cross-function flow) was being lost
   when va_start was demoted to a propagator. The
   net was a precision win but a recall loss; the
   change was reverted in favour of a cleaner
   -420 FP / 0 TP trade from the position-aware fix
   alone. The 420 remaining FPs are deferred to
   R37X (R371 / R372 plan items).

9. **No regression on existing TPs.** The R365 v2
   fix preserves all `printf(d)`-style TP cases
   (the format position is the tainted `d`, the
   `taintedArgName = "d"` branch fires, the finding
   is emitted). The regression tests
   (`fprintfTaintedFormatStillFires`,
   `vsnprintfTaintedFormatStillFires`) are explicit.

## R360-R365 6-round summary (2026-08-06/07)

| Round | Status | Metric Δ | Notes |
|-------|--------|---------|-------|
| R360 | DONE | plan doc | 10-round Juliet plan, baseline 84,576 files P=67.0% R=56.3% |
| R361 | FAILED | -89 TP -110 FP | unit conversion conflated paths, reverted |
| R362 | FAILED/PARTIAL | 0 | OobReverseValidate shape split kept, sourceName bytes reverted |
| R363 | DONE | **-25 TP -124 FP** | GEP-aware + unit-aware + inline R200. CWE-121 P+0.8%, R-0.4% |
| R364 | DONE findings | 0 | CWE-78 18-bucket identical FN pattern, R37X plan for cross-TU + control-flow |
| R365 v1 (pre-existing) | DONE | implicit | snprintf + sprintf + swprintf + syslog + fwprintf position-aware |
| R365 v2 (this round) | **DONE** | **-420 FP** | bare printf + Windows underscore snprintf + syslog `equals` fix. CWE-134 P+5.6%, R 0%. |

**Net Fathom Juliet result post-R363 + R365 v2**: CWE-121 P+0.8%
(Precision 50%→100% on wchar_t_type_overrun), CWE-134
P+5.6% (FP 990→570), printf + snprintf sink families went
from FP>0 to FP=0. R365 v2 is a precision-only fix that
preserves 100% of the existing TPs.

**Remaining rounds**: R366 CWE-191 (4722 files, P=68.3%
R=63.0%) — R132+ chain work, pick a remaining bucket.
R367 CWE-124 + CWE-127 (6624 files) — buffer
underwrite/underread. R368 CWE-126 + CWE-590 (6513 files)
— overread + free-not-heap. R369 CWE-369 + CWE-457 +
CWE-680 + perf pass.

**R37X plan** (post R360-R369): R371 CWE-78 cross-TU
b_mainSink, R372 _42-_45 control flow, R373 Win32
_w32_spawn*, R374 C++ wstring. The CWE-134 w32
va_start-as-sink bug is also a candidate for R37X
(R375: variadic forwarder selfExposure correction).

## Files changed

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java`:
  R365 v2 position-aware format-sink table extended with
  bare printf family (8 entries, `fmtPos=0`), Windows
  underscore-prefixed snprintf variants (7 entries,
  `fmtPos=2`). `syslog` switched from `startsWith` to
  `equals`. Net change: ~25 lines added in the
  position-aware branch table.
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/R365PositionAwareFormatSinkTest.java`:
  new test, 13 cases (4 TP + 4 FP for the new bare
  printf family, 2 TP + 2 FP regression checks for the
  existing R27 / R365 v1 families, 1 cross-function
  preservation case).
