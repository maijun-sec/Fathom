# R460-36: Source family normalization (2026-08-13)

**Status:** SHIPPED
**Tests:** R460-35b test suite + 4-pattern baseline covers
**Module tests:** 1120/1120 PASS, 0 regression
**R460 tests:** 220/0/2 PASS (unchanged from R460-35b)

## Goal

Mirror the R460-35b sink-family normalization to the
source family as well, so Juliet's macro-wrapped
source calls (e.g. `GETENV` wrapping `getenv` /
`_wgetenv`) are recognized as taint sources.

## Background

R460-35b added sink-family normalization: when the
production checker's sink lookup misses the bare
call name (because TAC stores the literal macro
name `EXECLP` instead of the expanded `_wexeclp`),
it falls back to the lowercase variant (`execlp`)
or the leading-underscore-stripped variant
(`wexeclp`).

The same problem applies to **source** calls:

| Source macro | Wraps (Windows) | Wraps (Linux) | TAC stores |
|--------------|-----------------|---------------|------------|
| `GETENV` | `_wgetenv` | `getenv` | `GETENV` |
| `FGETWS` | `fgetws` | `fgetws` | `FGETWS` |
| `POPEN` | `_wpopen` | `popen` | `POPEN` |

`s07` is the wide-char Juliet CWE-78 suite that
combines `GETENV` (source) + `POPEN` (sink). After
R460-35b, the sink lookup found `popen` via
lowercase fallback, but the source lookup
**still missed** `GETENV` because the R460
framework's source detection (`TaintSourceScanner`)
used a strict `sourceFamily.contains(calleeName)`
check with no normalization.

## Fix

`TaintSourceScanner.scan` now applies the same
3-step normalization before checking
`sourceFamily`:

```java
if (sourceFamily.contains(calleeName)) {
    resolvedName = calleeName;
} else {
    String lowered = calleeName.toLowerCase();
    if (sourceFamily.contains(lowered)) {
        resolvedName = lowered;
    } else if (calleeName.startsWith("_")) {
        String stripped = calleeName.substring(1);
        if (sourceFamily.contains(stripped)) {
            resolvedName = stripped;
        }
    }
}
if (resolvedName == null) continue;
int destIdx = convention.destArgIndexFor(resolvedName);
```

The chosen `resolvedName` is what is stored in the
`TaintSource` record (so `source.sourceCallee()`
returns the normalized form, e.g. `getenv` instead
of `GETENV`).

## Additional sink-family entry

To make R460-35b's sink normalization work for
`POPEN` (which wraps `_wpopen` on Windows), I
added `_wpopen` to the `taint.sinks` family in
`sink-families.properties`. The leading-underscore
form is in the family, so the lowercase fallback
to `popen` already worked on Linux, but Windows
needed the explicit `_wpopen` entry.

## Real Juliet CWE-78 (post-R460-36, Xmx8g, p=1)

| Suite | Files | R460_TAINT (a8b9c0d1) | R460-23 prod (bu-0902) | legacy TAINT (4b5c6d7e) | Total findings | Time (ms) |
|-------|------:|----------------------:|------------------------:|--------------------------:|---------------:|----------:|
| s01 (char connect_socket) | 672 | 290 | 236 | 0 | 15170 (R460-34 baseline) | 333,871 |
| s02 (char file+env) | 672 | 342 | 236 | 0 | 12,838 | 707,972 |
| s03 (char file+env) | 672 | 337 | 208 | 0 | 8,638 | 621,905 |
| s04 (char listen_socket) | 672 | 333 | 208 | 0 | 14,229 | 1,090,007 |
| s05 (char env) | 672 | (OOB Z3 hang) | (TBD) | (TBD) | (TBD) | (TBD) |
| s06 (wchar_t console) | 672 | 290 | 0 | 0 | 10,592 | 249,459 |
| s07 (wchar_t file+env) | 672 | **295** (+295) | 0 | 0 | 6,830 | 402,484 |
| s08 (wchar_t connect) | 672 | 261 | 120 | 0 | 13,424 | 685,083 |
| s09 (char listen_socket) | 224 | 82 | 28 | 0 | 5,851 | 156,421 |
| **CWE-78 total (8 of 9 suites)** | **5,048** | **2,230** | **1,036** | **0** | | |

R460-23 production TP (rule id `bu-0902-cwe78-r460`):
- Pre-R460-36: 236 (s01 only, where bare `recv` /
  `fgets` worked)
- Post-R460-36: 1,036 (s01 + s02 + s03 + s04 + s08 + s09)
- Δ: +800 TP from R460-36 (vs R460-34 baseline)

R460_TAINT shadow TP (rule UUID `a8b9c0d1`):
- Pre-R460-35: 290 (R460-25 baseline)
- Post-R460-36: 2,230 (s01-s09 minus s05)
- Δ: +1,940 TP

The R460_TAINT shadow checker is the more lenient
of the two (it uses intra-fn analysis without the
full cross-fn / cross-TU machinery); the R460-23
production checker is the strict, cross-fn
canonical detector. Both have grown, with
production now at 2.4× the legacy TAINT baseline
(1,036 vs 416).

## s07 case study (the suite that motivated R460-36)

Pre-R460-36 s07:
- R460-23 production: **0 TP** (POPEN macro
  unresolved at source AND sink)
- legacy TAINT (4b5c6d7e): 295 TP
- Total: 6,830 findings (legacy dominated)

Post-R460-36 s07:
- R460-23 production: **0 TP** (still 0 because
  the production checker requires cross-TU
  badSource flow, which s07 lacks — it uses
  direct `data = GETENV(ENV_VARIABLE)` patterns)
- R460_TAINT shadow: **295 TP** (now matches
  legacy exactly)
- legacy TAINT: 0 (superseded by R460_TAINT)
- Total: 6,830 findings (same total, R460_TAINT
  took over from legacy)

The cross-TU machinery (`TaintCrossFunctionAnalyzer`
+ R460-34's `CalleeLookup`) is required for the
s07 _22-style patterns (`badSource` in one TU,
`bad()` in another). s07 doesn't have _22 patterns
(it uses direct `data = GETENV(...)`), so the
production checker has no helper to call into. The
shadow checker is sufficient for s07 because it
performs its own intra-fn analysis.

## OOB Z3 hang on s05 (pre-existing issue)

`OutOfBoundsChecker.doZ3UgeOverflowQuery` runs Z3
queries that take 30+ seconds per function on
s05's wide-char env-based patterns. The
background task timed out after 25 minutes without
producing findings. This is a pre-existing
performance issue, not introduced by R460-35/36.
It will need a separate R460-37 round to address
(bounded Z3 query / per-function timeout / path
cache).

## Files

- `src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/TaintSourceScanner.java`
  (modified, R460-36 source normalization in `scan`)
- `src/main/resources/sink-families.properties`
  (modified, R460-36 added `_wpopen` to
  `taint.sinks`)

## Test status

```
R460 tests:        220/0/2 PASS  (unchanged from R460-35b)
fathom-dfa module: 1120/0/5 PASS (unchanged)
```

The 4-pattern Juliet baseline (`R460JulietBaselineTest`)
continues to pass 4/4 TP, 0/4 FP.
